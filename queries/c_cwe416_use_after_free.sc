// CWE-416: use after free.
import io.shiftleft.codepropertygraph.generated.nodes.{Call, Expression, Identifier, Method}
import CheckerCommon._
import CheckerDSL._

def sameDeclaration(a: Identifier, b: Identifier): Boolean = {
  val aRefs = a.refsTo.id.toSet
  val bRefs = b.refsTo.id.toSet
  aRefs.isEmpty || bRefs.isEmpty || aRefs.intersect(bRefs).nonEmpty
}
def usesOf(m: Method, identName: String, excludeCallId: Long, originatingIdent: Option[Identifier] = None): List[Identifier] =
  m.ast.isIdentifier.name(identName).l.filter { i =>
    i.inCall.l.exists(c => c.id() != excludeCallId && c.name != "<operator>.assignment") &&
      originatingIdent.forall(sameDeclaration(_, i))
  }

val emitter = new Emitter("__VISHAP_OUT_FILE__")

def recordUAFAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "use_after_free_safety", question)
  (identName, sinkLine)
}

def buildFinding(varName: String, freeFile: String, freeLine: Int, m: Method, firstUse: Identifier): Unit = {
  val useLine = firstUse.lineNumber.getOrElse(Int.MaxValue)
  val sourceStep = FlowStep(freeFile, freeLine, freeLine, freeLine, m.name, "")
  val sinkStep = FlowStep.ofWidened(firstUse, m)
  val summary = s"'$varName' freed at line $freeLine, used again at line $useLine with no reassignment found in between"
  val question = s"'$varName' was freed at line $freeLine and is used again at line $useLine - this checker's own detection " +
    s"is a one-hop, function-wide 'no reassignment in between' heuristic (not true CFG dominance), so it can miss a " +
    s"reassignment that happens through an ALIAS of '$varName' (a different pointer to the same storage, a struct field " +
    s"it's stored into and read back from, or a parameter passed by reference), or wrongly treat two UNRELATED variables " +
    s"that merely share the name '$varName' in different scopes as the same one. Given everything visible in this " +
    s"function, has '$varName' (or whatever it actually refers to at line $useLine) been reassigned, reallocated, or is " +
    s"it provably a different variable, on every path before this use? Answer SAFE only if you can point to concrete " +
    s"evidence of that; otherwise answer UNSAFE."
  emitter.emitOracleGated(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary), Map.empty,
    recordUAFAmbiguous(useLine, varName, m, question))
}

val knownExternalFreeWrapperNames = Set("rfbCloseClient")
val freeCallsRaw = cpg.call.l.filter(c =>
  c.name == "<operator>.delete" ||
    knownExternalFreeWrapperNames.contains(c.name) ||
    (c.name.toLowerCase.contains("free") && c.callee.l.forall(_.isExternal)))
val freeCallsDescendantIds: List[Set[Long]] = freeCallsRaw.map(_.ast.isCall.id.toSet)
val freeCalls = freeCallsRaw.zipWithIndex.filterNot { case (c, idx) =>
  freeCallsRaw.indices.exists(j => j != idx && freeCallsDescendantIds(j).contains(c.id()))
}.map(_._1)

freeCalls.foreach { free =>
  val identOpt: Option[Identifier] = arg1(free).collect { case i: Identifier => i }
  identOpt.foreach { ident =>
    val varName = ident.name
    val m = free.method
    val freeLine = free.lineNumber.getOrElse(Int.MinValue)
    val uses = usesOf(m, varName, free.id(), Some(ident))
      .filter(_.lineNumber.getOrElse(Int.MinValue) > freeLine)
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    uses.find(u => !reassignedBefore(m, varName, freeLine, u) && cfgReaches(free, u) && cfgReachesAvoidingReassign(varName, free, u))
      .foreach(firstUse => buildFinding(varName, free.file.name.headOption.getOrElse("?"), freeLine, m, firstUse))
  }
}

def aliasRootName(e: Expression): Option[String] = e match {
  case i: Identifier => Some(i.name)
  case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.flatMap(aliasRootName)
  case c: Call if c.name == "<operator>.addressOf" => c.argument.l.headOption.flatMap(interiorRootName)
  case _ => None
}
def interiorRootName(e: Expression): Option[String] = e match {
  case i: Identifier => Some(i.name)
  case c: Call if Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess", "<operator>.indirectIndexAccess").contains(c.name) =>
    c.argument.l.headOption.flatMap(interiorRootName)
  case _ => None
}
def assignedBetween(m: Method, name: String, fromLine: Int, toLine: Int): Boolean =
  m.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { a =>
    val ln = a.lineNumber.getOrElse(Int.MinValue)
    ln > fromLine && ln < toLine && a.argument.l.headOption.exists { case i: Identifier => i.name == name; case _ => false }
  }

freeCalls.foreach { free =>
  arg1(free) match {
    case Some(ident: Identifier) =>
      val m = free.method
      val varName = ident.name
      val freeLine = free.lineNumber.getOrElse(Int.MinValue)
      val assignsBefore = m.ast.isCall.filter(_.name == "<operator>.assignment").l
        .filter(_.lineNumber.getOrElse(Int.MaxValue) < freeLine)
      val forwardAliases: List[(String, Int)] = assignsBefore.flatMap { a =>
        (a.argument.l.headOption, a.argument.l.drop(1).headOption) match {
          case (Some(lhs: Identifier), Some(rhs)) if lhs.name != varName && aliasRootName(rhs).contains(varName) =>
            Some((lhs.name, a.lineNumber.getOrElse(Int.MaxValue)))
          case _ => None
        }
      }
      val reverseAliases: List[(String, Int)] = assignsBefore.flatMap { a =>
        (a.argument.l.headOption, a.argument.l.drop(1).headOption) match {
          case (Some(lhs: Identifier), Some(rhs: Identifier)) if lhs.name == varName && rhs.name != varName &&
              rhs.name != "NULL" && !rhs.name.matches("[A-Z0-9_]+") =>
            Some((rhs.name, a.lineNumber.getOrElse(Int.MaxValue)))
          case _ => None
        }
      }
      (forwardAliases ++ reverseAliases).distinct.foreach { case (aliasName, aliasLine) =>
        val stillAliased = !assignedBetween(m, varName, aliasLine, freeLine) && !assignedBetween(m, aliasName, aliasLine, freeLine)
        if (stillAliased) {
          val uses = usesOf(m, aliasName, free.id())
            .filter(_.lineNumber.getOrElse(Int.MinValue) > freeLine)
            .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          uses.find(u => !reassignedBefore(m, aliasName, freeLine, u) && cfgReaches(free, u) && cfgReachesAvoidingReassign(aliasName, free, u)).foreach { firstUse =>
            val useLine = firstUse.lineNumber.getOrElse(Int.MaxValue)
            val sourceStep = FlowStep(free.file.name.headOption.getOrElse("?"), freeLine, freeLine, freeLine, m.name, "")
            val sinkStep = FlowStep.ofWidened(firstUse, m)
            val summary = s"'$aliasName' aliases '$varName' (line $aliasLine), which was freed at line $freeLine; used again at line $useLine"
            val question = s"'$aliasName' is treated as an alias of '$varName' (assigned at/around line $aliasLine), which was freed " +
              s"at line $freeLine; '$aliasName' is used again at line $useLine with no reassignment of either name found in between. " +
              s"This alias relationship is a coarse, name-based inference (not a proven points-to fact), so it may be wrong, or the " +
              s"use at line $useLine may be provably safe for some other reason visible in this function. Given everything visible " +
              s"here, is this use genuinely safe? If you cannot be sure, answer UNSAFE."
            emitter.emitOracleGated(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary), Map.empty,
              recordUAFAmbiguous(useLine, aliasName, m, question))
          }
        }
      }
    case _ => ()
  }
}

def returnsFreedPointer(m: Method): Option[String] =
  m.ast.isCall.name("free", "<operator>.delete").l.flatMap { free =>
    arg1(free) match {
      case Some(ident: Identifier) =>
        val varName = ident.name
        val freeLine = free.lineNumber.getOrElse(Int.MinValue)
        m.ast.isReturn.l.filter(_.lineNumber.getOrElse(Int.MinValue) > freeLine)
          .flatMap(_.astChildren.l.collect { case i: Identifier if i.name == varName => i })
          .find(retIdent => !reassignedBefore(m, varName, freeLine, retIdent) && cfgReaches(free, retIdent))
          .map(_ => varName)
      case _ => None
    }
  }.headOption

lazy val freedReturningMethods: Set[String] = cpg.method.l.filter(m => returnsFreedPointer(m).isDefined).map(_.fullName).toSet

cpg.call.l.foreach { call =>
  if (call.callee.l.exists(callee => freedReturningMethods.contains(callee.fullName))) {
    call.inAssignment.target.isIdentifier.headOption.foreach { targetIdent =>
      val varName = targetIdent.name
      val m = call.method
      val callLine = call.lineNumber.getOrElse(Int.MinValue)
      val uses = usesOf(m, varName, call.id())
        .filter(_.lineNumber.getOrElse(Int.MinValue) > callLine)
        .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      uses.find(u => !reassignedBefore(m, varName, callLine, u))
        .foreach(firstUse => buildFinding(varName, call.file.name.headOption.getOrElse("?"), callLine, m, firstUse))
    }
  }
}

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

FunctionSummaryCpgPass.run(cpg)

def isCallerArgFreed(callerArg: Expression): Boolean = callerArg match {
  case i: Identifier =>
    val callLine = i.lineNumber.getOrElse(Int.MinValue)
    freeCalls.exists { free =>
      free.method == i.method &&
        (arg1(free) match { case Some(fi: Identifier) => fi.name == i.name; case _ => false }) &&
        free.lineNumber.getOrElse(Int.MaxValue) < callLine &&
        !reassignedBefore(i.method, i.name, free.lineNumber.getOrElse(Int.MinValue), i)
    }
  case _ => false
}

cpg.method.l.foreach { callee =>
  PointsToTaintRelay.relayedTaintFromCallerAddressOf(callee)(isCallerArgFreed).foreach {
    case relayedIdent: Identifier =>
      val varName = relayedIdent.name
      val originLine = relayedIdent.lineNumber.getOrElse(Int.MinValue)
      val uses = usesOf(callee, varName, -1L)
        .filter(_.lineNumber.getOrElse(Int.MinValue) >= originLine)
        .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      uses.find(u => !reassignedBefore(callee, varName, originLine, u))
        .foreach(firstUse => buildFinding(varName, callee.file.name.headOption.getOrElse("?"), originLine, callee, firstUse))
    case _ => ()
  }
}

def freesReferenceParam(callee: Method, idx: Int): Boolean = {
  val param = callee.parameter.index(idx).l
  param.nonEmpty && (param.head.typeFullName.endsWith("&") || param.head.typeFullName.contains("*")) && {
    val paramName = param.head.name
    callee.ast.isCall.name("free", "<operator>.delete").l.flatMap(arg1).exists {
      case i: Identifier => i.name == paramName
      case _ => false
    } || FunctionSummaryQueryApi.summaryFor(callee).freesParams.contains(idx)
  }
}

cpg.call.l.foreach { call =>
  call.argument.l.collectFirst {
    case argIdent: Identifier if (resolvedCallees(call) ++ resolvedVirtualCallee(call)).exists(callee => freesReferenceParam(callee, argIdent.argumentIndex)) => argIdent
  }.foreach { argIdent =>
    val varName = argIdent.name
    val m = call.method
    val callLine = call.lineNumber.getOrElse(Int.MinValue)
    val uses = usesOf(m, varName, call.id())
      .filter(_.lineNumber.getOrElse(Int.MinValue) > callLine)
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    uses.find(u => !reassignedBefore(m, varName, callLine, u) && cfgReaches(call, u) && cfgReachesAvoidingReassign(varName, call, u))
      .foreach(firstUse => buildFinding(varName, call.file.name.headOption.getOrElse("?"), callLine, m, firstUse))
  }
}

import io.shiftleft.codepropertygraph.generated.nodes.{ControlStructure, Return}

val invContainerTypes = Set("std.vector", "std.string", "std.deque", "std.basic_string")
val invMutators = Set("push_back", "emplace_back", "push_front", "emplace_front", "insert", "emplace", "erase", "clear", "resize", "assign", "append")
val invAliasAccessors = Set("begin", "data", "c_str")
val invRefAccessors = Set("front", "back", "at")
val invFieldOps = Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess")
val invIndexOps = Set("<operator>.indirectIndexAccess", "<operator>.indexAccess", "operator[]", "<operator>.fieldAccess", "<operator>.indirectFieldAccess")

def invTypeName(t: String): String = t.replace("*", "").replace("&", "").replace("const ", "").trim
def isInvType(t: String): Boolean = invContainerTypes.contains(invTypeName(t))

def invReceiverType(e: Expression, m: Method): Option[String] = e match {
  case i: Identifier if i.name == "this" => Some(i.typeFullName)
  case i: Identifier =>
    m.local.l.find(_.name == i.name).map(_.typeFullName) orElse m.parameter.l.find(_.name == i.name).map(_.typeFullName)
  case _ => None
}

def invContainerKey(e: Expression, m: Method): Option[String] = e match {
  case i: Identifier if i.name != "this" =>
    invReceiverType(i, m).filter(isInvType).map(_ => s"local:${m.fullName}:${i.name}")
  case c: Call if invFieldOps.contains(c.name) =>
    c.argument.l match {
      case List(base: Expression, field) =>
        invReceiverType(base, m).flatMap { t =>
          val st = invTypeName(t)
          val f = field.code.trim
          if (CapacityResolution.resolveStructTypeDecl(st).flatMap(_.member.l.find(_.name == f).map(_.typeFullName)).exists(isInvType)) Some(s"field:$st.$f")
          else None
        }
      case _ => None
    }
  case _ => None
}

def invReceiverOf(c: Call): Option[Expression] = c.argument.l.find(_.argumentIndex == 0)

val mutatedParamMemo = scala.collection.mutable.Map.empty[Long, Set[Int]]
def mutatedParamIndices(m: Method): Set[Int] = mutatedParamMemo.getOrElseUpdate(m.id(), {
  val params = m.parameter.l
  m.ast.isCall.filter(c => invMutators.contains(c.name)).l.flatMap { c =>
    invReceiverOf(c).collect { case i: Identifier => i.name }.toList.flatMap { pn =>
      params.filter(p => p.name == pn && isInvType(p.typeFullName) && (p.typeFullName.contains("&") || p.typeFullName.contains("*"))).map(_.index)
    }
  }.toSet
})

lazy val invDirectMutatorMethods: List[Method] =
  cpg.call.name(invMutators.toSeq: _*).l.filter(c => invReceiverOf(c).flatMap(r => invContainerKey(r, c.method)).isDefined).map(_.method).distinct
lazy val invMutatingParamMethods: List[(Method, Set[Int])] =
  invDirectMutatorMethods.flatMap { m => val s = mutatedParamIndices(m); if (s.nonEmpty) Some((m, s)) else None }
lazy val invNonExternalByName: Map[String, List[Method]] = cpg.method.filterNot(_.isExternal).l.groupBy(_.name)
lazy val invUnresolvedCallsByName: Map[String, List[Call]] =
  cpg.call.l.filter(_.methodFullName.contains("<unresolvedNamespace>")).groupBy(_.name)

def invUniqueByName(c: Call): Option[Method] =
  if (c.methodFullName.contains("<unresolvedNamespace>")) invNonExternalByName.get(c.name).filter(_.size == 1).map(_.head) else None
def invCalleesOf(c: Call): List[Method] = {
  val resolved = (resolvedCallees(c) ++ resolvedVirtualCallee(c)).toList.filterNot(_.isExternal)
  if (resolved.nonEmpty) resolved else invUniqueByName(c).toList
}
def invMutatingCalleeParams(c: Call): Set[Int] =
  invCalleesOf(c).flatMap(cm => invMutatingParamMethods.filter(_._1.fullName == cm.fullName).flatMap(_._2)).toSet

case class InvEvent(call: Call, key: String, line: Int, via: String)
def invMutationEvents(m: Method): List[InvEvent] = {
  val direct = m.ast.isCall.filter(c => invMutators.contains(c.name)).l.flatMap { c =>
    invReceiverOf(c).flatMap(r => invContainerKey(r, m)).map(k => InvEvent(c, k, c.lineNumber.getOrElse(Int.MaxValue), c.name))
  }
  val viaCallee = if (invMutatingParamMethods.isEmpty) Nil else m.ast.isCall.l.flatMap { c =>
    val idxs = invMutatingCalleeParams(c)
    if (idxs.isEmpty) Nil
    else c.argument.l.filter(a => idxs.contains(a.argumentIndex)).flatMap(a => invContainerKey(a, m)).map(k => InvEvent(c, k, c.lineNumber.getOrElse(Int.MaxValue), c.name))
  }
  direct ++ viaCallee
}

val interiorKeyMemo = scala.collection.mutable.Map.empty[Long, Option[String]]
def interiorContainerKeyOf(callee: Method): Option[String] = interiorKeyMemo.getOrElseUpdate(callee.id(), {
  val rt = callee.methodReturn.typeFullName
  if (!(rt.contains("*") || rt.contains("&") || rt.contains("iterator") || rt == "ANY")) None
  else {
    val returnsInterior = callee.ast.isReturn.l.exists(r => r.astChildren.l.collectFirst { case e: Expression => e }.exists {
      case c: Call => c.name == "<operator>.addressOf" || invAliasAccessors.contains(c.name)
      case _ => false
    })
    val keys = callee.ast.isCall.filter(c => invFieldOps.contains(c.name)).l.flatMap(c => invContainerKey(c, callee)).distinct
    if (returnsInterior && keys.size == 1) keys.headOption else None
  }
})

def invElementRootKey(e: Expression, m: Method): Option[String] = e match {
  case c: Call if invIndexOps.contains(c.name) || invRefAccessors.contains(c.name) || invAliasAccessors.contains(c.name) =>
    c.argument.l.headOption.flatMap(a => invContainerKey(a, m).orElse(invElementRootKey(a, m)))
  case _ => None
}

def invDerivedKey(rhs: Expression, m: Method): Option[(String, Boolean)] = rhs match {
  case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.flatMap(invDerivedKey(_, m))
  case c: Call if invAliasAccessors.contains(c.name) => invReceiverOf(c).flatMap(r => invContainerKey(r, m)).map((_, false))
  case c: Call if invRefAccessors.contains(c.name) => invReceiverOf(c).flatMap(r => invContainerKey(r, m)).map((_, true))
  case c: Call if c.name == "<operator>.addressOf" => c.argument.l.headOption.flatMap(invElementRootKey(_, m)).map((_, false))
  case c: Call if invIndexOps.contains(c.name) && !invFieldOps.contains(c.name) => invElementRootKey(c, m).map((_, true))
  case c: Call => invCalleesOf(c).flatMap(interiorContainerKeyOf).headOption.map((_, false))
  case _ => None
}

def invExitBetween(ev: Call, useLine: Int): Boolean = {
  val evLine = ev.lineNumber.getOrElse(Int.MaxValue)
  ev.astParent.astChildren.l.exists { s =>
    val ln = s.lineNumber.getOrElse(Int.MinValue)
    ln > evLine && ln < useLine && (s match {
      case _: Return => true
      case cs: ControlStructure => cs.controlStructureType == "BREAK" || cs.controlStructureType == "CONTINUE"
      case _ => false
    })
  }
}

def invReassignedInWindow(assigns: List[Call], name: String, evLine: Int, useLine: Int): Boolean =
  assigns.exists { a =>
    val ln = a.lineNumber.getOrElse(Int.MinValue)
    ln >= evLine && ln < useLine && a.argument.l.headOption.exists { case i: Identifier => i.name == name; case _ => false }
  }

def invIsUse(i: Identifier, ev: Call): Boolean =
  i.astParent.isInstanceOf[Return] || i.inCall.l.exists(c => c.id() != ev.id() && c.name != "<operator>.assignment")

lazy val invCandidateMethods: List[Method] =
  (invDirectMutatorMethods ++ (if (invMutatingParamMethods.isEmpty) Nil
    else invMutatingParamMethods.flatMap { case (callee, _) =>
      callSitesIntoIncludingDeclOnlySiblings(callee).toList.map(_.method) ++ invUnresolvedCallsByName.getOrElse(callee.name, Nil).map(_.method)
    })).distinct

val invEmitted = scala.collection.mutable.Set.empty[(Long, String, Int)]
invCandidateMethods.foreach { m =>
  val events = invMutationEvents(m)
  if (events.nonEmpty) {
    val assigns = m.ast.isCall.name("<operator>.assignment").l
    val reserves = m.ast.isCall.name("reserve").l
    events.foreach { ev =>
      assigns.foreach { a =>
        val aLine = a.lineNumber.getOrElse(Int.MaxValue)
        (a.argument.l.headOption, a.argument.l.drop(1).headOption) match {
          case (Some(lhs: Identifier), Some(rhs)) if aLine < ev.line && lhs.name != "this" =>
            invDerivedKey(rhs, m).filter(_._1 == ev.key).foreach { case (_, needsAliasType) =>
              val vType = invReceiverType(lhs, m).getOrElse("")
              val aliasTyped = vType.contains("*") || vType.contains("&") || vType.contains("iterator")
              val reserved = reserves.exists(r => r.lineNumber.getOrElse(Int.MaxValue) < aLine && invReceiverOf(r).flatMap(x => invContainerKey(x, m)).contains(ev.key))
              if ((!needsAliasType || aliasTyped) && !reserved && !assignedBetween(m, lhs.name, aLine, ev.line)) {
                val uses = m.ast.isIdentifier.l.filter(i => i.name == lhs.name && i.lineNumber.getOrElse(Int.MinValue) > ev.line && invIsUse(i, ev.call))
                  .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
                uses.find(u => !invReassignedInWindow(assigns, lhs.name, ev.line, u.lineNumber.getOrElse(Int.MaxValue)) && !reassignedBefore(m, lhs.name, ev.line, u) && cfgReaches(ev.call, u) && !invExitBetween(ev.call, u.lineNumber.getOrElse(Int.MaxValue))).foreach { u =>
                  val useLine = u.lineNumber.getOrElse(Int.MaxValue)
                  if (invEmitted.add((m.id(), lhs.name, useLine))) {
                    val sourceStep = FlowStep(ev.call.file.name.headOption.getOrElse("?"), ev.line, ev.line, ev.line, m.name, "")
                    val sinkStep = FlowStep.ofWidened(u, m)
                    val summary = s"'${lhs.name}' points into container '${ev.key}' (line $aLine); '${ev.via}' at line ${ev.line} may reallocate it; '${lhs.name}' used again at line $useLine"
                    val question = s"'${lhs.name}' points into container '${ev.key}' (line $aLine); '${ev.via}' at line ${ev.line} MAY " +
                      s"reallocate that container's backing storage, which would invalidate any pointer/iterator into it; '${lhs.name}' " +
                      s"is used again at line $useLine with no reassignment found in between. Whether '${ev.via}' actually reallocates " +
                      s"depends on the container's real capacity/growth behavior at runtime, which this checker cannot see - given " +
                      s"everything visible in this function, is this use genuinely safe (e.g. because the container's capacity was " +
                      s"already reserved large enough, or '${lhs.name}' is refreshed some other way before this use)? If you cannot " +
                      s"be sure, answer UNSAFE."
                    emitter.emitOracleGated(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary), Map.empty,
                      recordUAFAmbiguous(useLine, lhs.name, m, question))
                  }
                }
              }
            }
          case _ => ()
        }
      }
    }
  }
}

def fieldAccessOccurrences(m: Method, baseName: String, fieldName: String): List[Call] =
  m.ast.isCall.filter(c => c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess").l
    .filter(fa => fieldAccessTarget(fa).contains((baseName, fieldName)))

def fieldAliasAt(varName: String, at: CfgNode): Option[(String, String)] = {
  val m = at.method
  val atLine = at.lineNumber.getOrElse(Int.MinValue)
  val priorAssigns = m.ast.isCall.name("<operator>.assignment").l
    .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == varName; case _ => false })
    .filter(_.lineNumber.getOrElse(Int.MaxValue) < atLine)
  priorAssigns.sortBy(_.lineNumber.getOrElse(-1)).lastOption.flatMap { lastAssign =>
    val assignLine = lastAssign.lineNumber.getOrElse(Int.MinValue)
    val rhsOpt = lastAssign.argument.l.drop(1).headOption.map {
      case cast: Call if cast.name == "<operator>.cast" => cast.argument.l.drop(1).headOption.getOrElse(cast)
      case other => other
    }
    rhsOpt.collect { case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" => fa }
      .flatMap(fieldAccessTarget)
      .filter { case (baseName, fieldName) =>
        !m.ast.isCall.name("<operator>.assignment").l.exists { a =>
          val ln = a.lineNumber.getOrElse(Int.MinValue)
          ln > assignLine && ln < atLine && a.argument.l.headOption.exists(lhs => fieldAccessTarget(lhs).contains((baseName, fieldName)))
        }
      }
  }
}

val fieldFreeCalls: List[(Call, Option[Call], (String, String))] = freeCalls.flatMap { c =>
  arg1(c) match {
    case Some(fa: Call) if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
      fieldAccessTarget(fa).map(t => (c, Some(fa), t)).toList
    case Some(i: Identifier) =>
      fieldAliasAt(i.name, c).map(t => (c, None, t)).toList
    case _ => Nil
  }
}

def freedBySameInlinedStatement(call: Call, baseName: String, fieldName: String): Boolean =
  call.ast.isCall.name("<operator>.assignment").exists { a =>
    a.argument.l.headOption.exists(lhs => fieldAccessTarget(lhs).contains((baseName, fieldName)))
  }

fieldFreeCalls.foreach { case (firstFree, freeFieldAccessOpt, (baseName, fieldName)) =>
  val m = firstFree.method
  val freeLine = firstFree.lineNumber.getOrElse(Int.MinValue)
  val laterUses = fieldAccessOccurrences(m, baseName, fieldName)
    .filter(fa => !freeFieldAccessOpt.exists(_.id() == fa.id()) && !isAssignTarget(fa) && fa.lineNumber.getOrElse(Int.MinValue) > freeLine)
    .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
  if (!freedBySameInlinedStatement(firstFree, baseName, fieldName)) {
  laterUses.find(u => cfgReaches(firstFree, u) && fieldPathAvoidsReset(baseName, fieldName, firstFree, u))
    .foreach { firstUse =>
      val useLine = firstUse.lineNumber.getOrElse(-1)
      val sourceStep = FlowStep(firstFree.file.name.headOption.getOrElse("?"), freeLine, freeLine, freeLine, m.name, "")
      val sinkStep = FlowStep.ofWidened(firstUse, m)
      val summary = s"'$baseName.$fieldName' freed at line $freeLine, used again at line $useLine with no reassignment found in between"
      val question = s"'$baseName.$fieldName' was freed at line $freeLine and is used again at line $useLine - this checker's own " +
        s"detection is a one-hop, function-wide 'no reassignment in between' heuristic (not true CFG dominance), applied to a " +
        s"struct field rather than a plain variable, so it can miss a reset through a different field-access path, a whole-struct " +
        s"overwrite, or a reallocation it doesn't recognize. Given everything visible in this function, has '$baseName.$fieldName' " +
        s"been reset, reassigned, or reallocated on every path before this use? Answer SAFE only if you can point to concrete " +
        s"evidence of that; otherwise answer UNSAFE."
      emitter.emitOracleGated(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary), Map.empty,
        recordUAFAmbiguous(useLine, s"$baseName.$fieldName", m, question))
    }
  }
}

def fieldBaseIsPointerParam(baseName: String, m: Method): Boolean =
  m.parameter.l.exists(p => p.name == baseName && p.typeFullName.endsWith("*"))

def fieldExitReachableAvoidingReset(baseName: String, fieldName: String, from: CfgNode, exit: CfgNode): Boolean = {
  def isReset(n: CfgNode): Boolean =
    n.ast.isCall.name("<operator>.assignment").exists { a =>
      a.argument.l.headOption.exists(lhs => fieldAccessTarget(lhs).contains((baseName, fieldName)))
    } ||
    n.ast.isCall.name("memset", "explicit_bzero", "bzero").exists { c =>
      c.argument.l.headOption.exists { case i: Identifier => i.name == baseName; case _ => false }
    } ||
    n.ast.isCall.filter(c => c.name == "<operator>.delete" || (c.name.toLowerCase.contains("free") && c.callee.l.forall(_.isExternal))).exists { c =>
      c.argument.l.headOption.exists { case i: Identifier => i.name == baseName; case _ => false }
    }
  if (from.id() == exit.id()) true
  else {
    val seen = scala.collection.mutable.Set[Long](exit.id())
    var frontier: List[CfgNode] = List(exit)
    var steps = 0
    var reached = false
    while (frontier.nonEmpty && steps < 500 && !reached) {
      val next = frontier.flatMap(_.cfgPrev.l).filter(n => seen.add(n.id()))
      if (next.exists(_.id() == from.id())) reached = true
      frontier = next.filterNot(isReset)
      steps += 1
    }
    reached
  }
}

fieldFreeCalls.foreach { case (firstFree, _, (baseName, fieldName)) =>
  val m = firstFree.method
  if (fieldBaseIsPointerParam(baseName, m) && !m.name.startsWith("~") &&
      !freedBySameInlinedStatement(firstFree, baseName, fieldName)) {
    val exit = m.methodReturn
    if (fieldExitReachableAvoidingReset(baseName, fieldName, firstFree, exit)) {
      val freeLine = firstFree.lineNumber.getOrElse(Int.MinValue)
      val sourceStep = FlowStep(firstFree.file.name.headOption.getOrElse("?"), freeLine, freeLine, freeLine, m.name, "")
      val sinkStep = FlowStep.ofWidened(exit, m)
      val summary = s"'$baseName.$fieldName' freed at line $freeLine but left un-reset (no reassignment found) on a path reaching this method's exit - the caller-owned struct this field belongs to ends this call holding a dangling pointer"
      val question = s"'$baseName.$fieldName' is freed at line $freeLine and our analysis found no reset of it on a path reaching " +
        s"this method's exit; since '$baseName' is a pointer PARAMETER (the caller-owned struct outlives this call), the struct " +
        s"would end this call holding a dangling pointer in that field. This is a newer, less-certain judgment than a same-function " +
        s"free-then-use (it depends on whether the CALLER actually dereferences this field again afterward, which this checker " +
        s"cannot see) - the common, safe 'free once at teardown, never touch again' idiom can look identical to this pattern. Given " +
        s"everything visible in this function, is leaving '$baseName.$fieldName' un-reset here genuinely safe (e.g. because the " +
        s"whole struct is being torn down/freed itself right after, or some other field/flag marks it as no longer valid)? If you " +
        s"cannot be sure, answer UNSAFE."
      emitter.emitOracleGated(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary), Map.empty,
        recordUAFAmbiguous(freeLine, s"$baseName.$fieldName:exit", m, question))
    }
  }
}

emitter.close()
LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
