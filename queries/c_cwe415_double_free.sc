// CWE-415: double free.
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, Expression, Identifier, Method}
import CheckerCommon._
import CheckerDSL._

val emitter = new Emitter("__VISHAP_OUT_FILE__")

def recordDoubleFreeAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "double_free_safety", question)
  (identName, sinkLine)
}

def emitFinding(sourceFile: String, sourceLine: Int, sinkNode: AstNode, sinkMethod: Method, summary: String): Unit = {
  val sourceStep = FlowStep(sourceFile, sourceLine, sourceLine, sourceLine, sinkMethod.name, "")
  val sinkStep = FlowStep.ofWidened(sinkNode, sinkMethod)
  val sinkLine = sinkStep.rawLine
  val identName = sinkNode.code.take(80)
  val question = s"Our analysis flagged a probable double-free: $summary. This detection is a one-hop, function-wide 'no " +
    s"reassignment in between' heuristic (not true CFG dominance or full interprocedural resolution - see this checker's own " +
    s"header comment), so it can miss a reassignment through an alias/parameter/different code path it doesn't recognize, or " +
    s"wrongly conflate two different allocations/variables that merely share a name. Given everything visible in this " +
    s"function, has the freed value been reassigned, reallocated, or is it provably a different variable, on every path " +
    s"before this second free? Answer SAFE only if you can point to concrete evidence of that; otherwise answer UNSAFE."
  emitter.emitOracleGated(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary), Map.empty,
    recordDoubleFreeAmbiguous(sinkLine, identName, sinkMethod, question))
}

lazy val freeSinkArgs: List[Expression] = cpg.call.l.filter(c =>
  c.name == "<operator>.delete" || (c.name.toLowerCase.contains("free") && c.callee.l.forall(_.isExternal))
).flatMap(arg1)
val freesVarMemo = scala.collection.mutable.Map.empty[List[Long], Boolean]
def freesVar(varUses: List[Identifier]): Boolean =
  varUses.nonEmpty && freesVarMemo.getOrElseUpdate(varUses.map(_.id()).sorted,
    freeSinkArgs.reachableByFlows(varUses).l.nonEmpty)

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

FunctionSummaryCpgPass.run(cpg)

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
  if ((resolvedCallees(call) ++ resolvedVirtualCallee(call)).exists(callee => freedReturningMethods.contains(callee.fullName))) {
    call.inAssignment.target.isIdentifier.headOption.foreach { targetIdent =>
      val varName = targetIdent.name
      val m = call.method
      val callLine = call.lineNumber.getOrElse(Int.MinValue)
      val laterFreesInCaller = cpg.call.name("free", "<operator>.delete").l.filter { c =>
        c.method == m &&
          (arg1(c) match { case Some(i: Identifier) => i.name == varName; case _ => false }) &&
          c.lineNumber.getOrElse(Int.MinValue) > callLine
      }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      laterFreesInCaller.headOption.foreach { secondFree =>
        val secondLine = secondFree.lineNumber.getOrElse(Int.MaxValue)
        if (!reassignedBefore(m, varName, callLine, secondFree)) {
          val summary = s"'$varName' returned already-freed at line $callLine (freed inside the called function), freed again at line $secondLine with no reassignment found in between"
          emitFinding(call.file.name.headOption.getOrElse("?"), callLine, secondFree, m, summary)
        }
      }
    }
  }
}

def indirectionOf(e: Expression): Option[String] = e match {
  case c: Call if c.name == "<operator>.indirection" =>
    c.argument.l.headOption.collect { case i: Identifier => i.name }
  case _ => None
}

def forwardsParam(e: Expression, paramName: String): Boolean = e match {
  case i: Identifier => i.name == paramName
  case c: Call if c.name == "<operator>.cast" =>
    c.argument.l.drop(1).headOption.exists(forwardsParam(_, paramName))
  case _ => false
}

val outputParamMayWriteFreedMemo = scala.collection.mutable.Map.empty[(Long, Int), Boolean]
def outputParamMayWriteFreed(callee: Method, paramIndex: Int, depth: Int = 0): Boolean =
  outputParamMayWriteFreedMemo.getOrElseUpdate((callee.id(), paramIndex), {
    callee.parameter.index(paramIndex).l.headOption.exists { p =>
      val paramName = p.name
      val directlyFreed = callee.ast.isCall.name("free", "<operator>.delete").l.exists { free =>
        arg1(free).flatMap(indirectionOf).contains(paramName) && {
          val freeLine = free.lineNumber.getOrElse(Int.MinValue)
          !callee.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { a =>
            a.lineNumber.getOrElse(Int.MinValue) > freeLine &&
              a.argument.l.headOption.exists(indirectionOf(_).contains(paramName))
          }
        }
      }
      lazy val forwardedFreed = depth < 3 && callee.ast.isCall.filterNot(c => c.name == "free" || c.name == "<operator>.delete").l.exists { innerCall =>
        innerCall.argument.l.find(a => a.argumentIndex > 0 && forwardsParam(a, paramName)).exists { matchedArg =>
          (resolvedCallees(innerCall) ++ resolvedVirtualCallee(innerCall) ++ resolvedStructFieldPointerCallees(innerCall)).exists { innerCallee =>
            innerCallee.parameter.index(matchedArg.argumentIndex).l.exists { ip =>
              outputParamMayWriteFreed(innerCallee, ip.index, depth + 1)
            }
          }
        }
      }
      directlyFreed || forwardedFreed
    }
  })

val freeCallsRaw = cpg.call.l.filter(c =>
  c.name == "<operator>.delete" ||
    (c.name.toLowerCase.contains("free") && c.callee.l.forall(_.isExternal)))
val freeCallsDescendantIds: List[Set[Long]] = freeCallsRaw.map(_.ast.isCall.id.toSet)
val freeCalls = freeCallsRaw.zipWithIndex.filterNot { case (c, idx) =>
  freeCallsRaw.indices.exists(j => j != idx && freeCallsDescendantIds(j).contains(c.id()))
}.map(_._1)

val deepFreeCallMemo = scala.collection.mutable.Map.empty[(Long, String), Option[Call]]
def deepFreeCallIn(callee: Method, paramName: String): Option[Call] =
  deepFreeCallMemo.getOrElseUpdate((callee.id(), paramName), {
    val paramUses = callee.ast.isIdentifier.name(paramName).l
    callee.ast.isCall.name("free", "<operator>.delete").l.find(c => arg1(c).iterator.reachableByFlows(paramUses).nonEmpty)
  })

def sameDeclaration(a: Identifier, b: Identifier): Boolean = {
  val aRefs = a.refsTo.id.toSet
  val bRefs = b.refsTo.id.toSet
  aRefs.isEmpty || bRefs.isEmpty || aRefs.intersect(bRefs).nonEmpty
}

freeCalls.foreach { firstFree =>
  val identOpt: Option[Identifier] = arg1(firstFree).collect { case i: Identifier => i }
  identOpt.foreach { ident =>
    val varName = ident.name
    val m = firstFree.method
    val firstLine = firstFree.lineNumber.getOrElse(Int.MinValue)

    val laterFrees = freeCalls.filter { c =>
      c.method == m && c.id() != firstFree.id() &&
        (arg1(c) match { case Some(i: Identifier) => i.name == varName && sameDeclaration(ident, i); case _ => false }) &&
        c.lineNumber.getOrElse(Int.MinValue) > firstLine
    }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))

    val directHit: Option[(Call, String)] = laterFrees.find { secondFree =>
      !reassignedBefore(m, varName, firstLine, secondFree) && cfgReaches(firstFree, secondFree) && cfgReachesAvoidingReassign(varName, firstFree, secondFree)
    }.map { secondFree =>
      val secondLine = secondFree.lineNumber.getOrElse(Int.MaxValue)
      (secondFree, s"'$varName' freed at line $firstLine, freed again at line $secondLine with no reassignment found in between")
    }

    lazy val indirectHit: Option[(Call, String)] = {
      val sameVarUses = m.ast.isIdentifier.name(varName).l.filter(_.lineNumber.getOrElse(Int.MinValue) > firstLine)
      val passedToCalls = sameVarUses.flatMap(_.inCall.l).filter(c => c.name != "free" && (!c.name.startsWith("<operator>") || c.name == "<operator>.pointerCall")).l
      passedToCalls.sortBy(_.lineNumber.getOrElse(Int.MaxValue)).flatMap { call =>
        val callLine = call.lineNumber.getOrElse(Int.MaxValue)
        if (reassignedBefore(m, varName, firstLine, call) || !cfgReaches(firstFree, call) || !cfgReachesAvoidingReassign(varName, firstFree, call)) None
        else {
          val args = call.argument.l
          val ourIds = sameVarUses.map(_.id()).toSet
          val argIndexOpt = args.find(a => ourIds.contains(a.id())).map(_.argumentIndex)
          val calleeFreesIt = argIndexOpt.exists { idx =>
            (resolvedCallees(call) ++ resolvedVirtualCallee(call)).exists { callee =>
              val param = callee.parameter.index(idx).l
              param.nonEmpty && freesVar(callee.ast.isIdentifier.name(param.head.name).l)
            }
          }
          if (calleeFreesIt) {
            argIndexOpt.foreach { idx =>
              (resolvedCallees(call) ++ resolvedVirtualCallee(call)).foreach { callee =>
                callee.parameter.index(idx).l.foreach { param =>
                  deepFreeCallIn(callee, param.name).foreach { deepFree =>
                    val deepLine = deepFree.lineNumber.getOrElse(-1)
                    emitFinding(callee.file.name.headOption.getOrElse("?"), firstLine, deepFree, callee,
                      s"'${param.name}' (aliases '$varName', freed by the caller at line $firstLine) freed again at line $deepLine")
                  }
                }
              }
            }
          }
          if (calleeFreesIt) Some((call, s"'$varName' freed at line $firstLine, then passed at line $callLine to ${call.name}() whose parameter itself reaches free()"))
          else None
        }
      }.headOption
    }

    lazy val aliasHit: Option[(Call, String)] = {
      val laterFreesAnyName = freeCalls.filter { c =>
        c.method == m && c.id() != firstFree.id() && c.lineNumber.getOrElse(Int.MinValue) > firstLine
      }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      laterFreesAnyName.flatMap { c =>
        arg1(c) match {
          case Some(otherIdent: Identifier) if PointsToResults.mayAlias(ident, otherIdent) && cfgReaches(firstFree, c) =>
            Some((c, s"'$varName' freed at line $firstLine, and '${otherIdent.name}' - which points-to analysis shows aliases the same location - freed again at line ${c.lineNumber.getOrElse(-1)}"))
          case _ => None
        }
      }.headOption
    }

    val hitOpt = directHit.orElse(indirectHit).orElse(aliasHit)
    hitOpt.foreach { case (sinkCall, summary) =>
      emitFinding(firstFree.file.name.headOption.getOrElse("?"), firstLine, sinkCall, m, summary)
    }
  }
}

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
    val laterFreesInCaller = cpg.call.name("free", "<operator>.delete").l.filter { c =>
      c.method == m &&
        (arg1(c) match { case Some(i: Identifier) => i.name == varName; case _ => false }) &&
        c.lineNumber.getOrElse(Int.MinValue) > callLine
    }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    laterFreesInCaller.find(c => cfgReaches(call, c) && cfgReachesAvoidingReassign(varName, call, c)).foreach { secondFree =>
      val secondLine = secondFree.lineNumber.getOrElse(Int.MaxValue)
      if (!reassignedBefore(m, varName, callLine, secondFree)) {
        val summary = s"'$varName' freed inside ${call.name}() via its own C++ reference parameter at line $callLine, freed again at line $secondLine with no reassignment found in between"
        emitFinding(call.file.name.headOption.getOrElse("?"), callLine, secondFree, m, summary)
      }
    }
  }
}

cpg.method.l.foreach { callee =>
  PointsToTaintRelay.relayedTaintFromCallerAddressOf(callee)(isCallerArgFreed).foreach {
    case relayedIdent: Identifier if freesVar(callee.ast.isIdentifier.name(relayedIdent.name).l) =>
      callee.ast.isCall.name("free", "<operator>.delete").l
        .find(c => arg1(c) match { case Some(i: Identifier) => i.name == relayedIdent.name; case _ => false })
        .foreach { secondFree =>
          val sinkLine = secondFree.lineNumber.getOrElse(-1)
          val summary = s"'${relayedIdent.name}' received via address-of a value already freed in the caller, freed again at line $sinkLine"
          emitFinding(callee.file.name.headOption.getOrElse("?"), relayedIdent.lineNumber.getOrElse(-1), secondFree, callee, summary)
        }
    case _ => ()
  }
}

lazy val globalReadersByNameType: Map[(String, String), List[(Method, String)]] =
  cpg.call.name("<operator>.assignment").l.flatMap { a2 =>
    a2.argument.l.drop(1).headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }.flatMap { globalIdent =>
      a2.argument.l.headOption.collect { case ri: Identifier => ri.name }.map { readerVarName =>
        ((globalIdent.name, globalIdent.typeFullName), (a2.method, readerVarName))
      }
    }
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

cpg.call.name("<operator>.assignment").l.foreach { a =>
  val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }
  val rhsIdentOpt = a.argument.l.drop(1).headOption.collect { case i: Identifier => i }
  (lhsGlobalOpt, rhsIdentOpt) match {
    case (Some(globalIdent), Some(rhsIdent)) if isCallerArgFreed(rhsIdent) =>
      globalReadersByNameType.getOrElse((globalIdent.name, globalIdent.typeFullName), Nil).foreach {
        case (m2, readerVarName) =>
          freeCalls.find(fc => fc.method == m2 && (arg1(fc) match { case Some(i: Identifier) => i.name == readerVarName; case _ => false }))
            .foreach { secondFree =>
              val sinkLine = secondFree.lineNumber.getOrElse(-1)
              val summary = s"'$readerVarName' received via global variable '${globalIdent.name}' a value already freed in a different function, freed again at line $sinkLine"
              emitFinding(a.file.name.headOption.getOrElse("?"), rhsIdent.lineNumber.getOrElse(-1), secondFree, m2, summary)
            }
      }
    case _ => ()
  }
}

val wrapperFreedParamIndexMemo2 = scala.collection.mutable.Map.empty[Long, Option[Int]]
def wrapperFreedParamIndexFieldAware(callee: Method, depth: Int = 0): Option[Int] =
  if (depth > 3) None
  else wrapperFreedParamIndexMemo2.getOrElseUpdate(callee.id(), {
    callee.parameter.l.find { p =>
      val paramName = p.name
      val directlyFreed = callee.ast.isCall.name("free", "<operator>.delete").l.flatMap(arg1).exists {
        case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
          fa.argument.l.headOption.exists { case i: Identifier => i.name == paramName; case _ => false } &&
            !callee.ast.isCall.filter(_.name == "<operator>.assignment").exists(_.argument.l.headOption.exists(_.code == fa.code)) &&
            !callee.ast.isCall.filter(_.name == "memset").exists(_.argument.l.headOption.exists { case i: Identifier => i.name == paramName; case _ => false })
        case i: Identifier => i.name == paramName
        case _ => false
      }
      lazy val transitivelyFreed = callee.ast.isCall.filterNot(c => c.name == "free" || c.name == "<operator>.delete").l.exists { innerCall =>
        innerCall.argument.l.exists {
          case i: Identifier if i.name == paramName && i.argumentIndex > 0 =>
            (resolvedCallees(innerCall) ++ resolvedVirtualCallee(innerCall)).exists { innerCallee =>
              innerCallee.parameter.index(i.argumentIndex).l.exists(ip => wrapperFreedParamIndexFieldAware(innerCallee, depth + 1).contains(ip.index))
            }
          case _ => false
        }
      }
      directlyFreed || transitivelyFreed
    }.map(_.index)
  })

lazy val wrapperDeallocMethods2: List[(Method, Int)] =
  cpg.method.filterNot(_.isExternal).l.flatMap(m => wrapperFreedParamIndexFieldAware(m).map(idx => (m, idx)))

lazy val wrapperFreeSites2: List[(Call, Identifier)] =
  wrapperDeallocMethods2.flatMap { case (callee, idx) =>
    (callSitesIntoIncludingDeclOnlySiblings(callee) ++ virtualDispatchCallSitesInto(callee)).flatMap { call =>
      call.argument.l.find(_.argumentIndex == idx).collect { case i: Identifier => (call, i) }
    }
  }

wrapperFreeSites2.foreach { case (firstCall, ident) =>
  val varName = ident.name
  val m = firstCall.method
  val firstLine = firstCall.lineNumber.getOrElse(Int.MinValue)
  val laterSameNameWrapperCalls = wrapperFreeSites2.filter { case (c, i) =>
    c.method == m && c.id() != firstCall.id() && i.name == varName &&
      c.lineNumber.getOrElse(Int.MinValue) > firstLine
  }
  laterSameNameWrapperCalls.sortBy(_._1.lineNumber.getOrElse(Int.MaxValue)).headOption.foreach { case (secondCall, _) =>
    if (!reassignedBefore(m, varName, firstLine, secondCall) && cfgReaches(firstCall, secondCall) && cfgReachesAvoidingReassign(varName, firstCall, secondCall)) {
      val secondLine = secondCall.lineNumber.getOrElse(-1)
      val summary = s"'$varName' released via a wrapper deallocator (${firstCall.name}()) at line $firstLine, released again via the same wrapper at line $secondLine"
      emitFinding(firstCall.file.name.headOption.getOrElse("?"), firstLine, secondCall, m, summary)
    }
  }
}

wrapperFreeSites2.foreach { case (firstCall, ident) =>
  val varName = ident.name
  val m = firstCall.method
  val firstLine = firstCall.lineNumber.getOrElse(Int.MinValue)
  val laterLiteralFrees = freeCalls.filter { c =>
    c.method == m && c.lineNumber.getOrElse(Int.MinValue) > firstLine &&
      (arg1(c) match { case Some(i: Identifier) => i.name == varName; case _ => false })
  }
  laterLiteralFrees.sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption.foreach { secondCall =>
    if (!reassignedBefore(m, varName, firstLine, secondCall) && cfgReaches(firstCall, secondCall) && cfgReachesAvoidingReassign(varName, firstCall, secondCall)) {
      val secondLine = secondCall.lineNumber.getOrElse(-1)
      val summary = s"'$varName' released via a wrapper deallocator (${firstCall.name}()) at line $firstLine, released again via ${secondCall.name}() at line $secondLine"
      emitFinding(firstCall.file.name.headOption.getOrElse("?"), firstLine, secondCall, m, summary)
    }
  }
}

def fieldReassignedBefore(m: Method, baseName: String, fieldName: String, fromLine: Int, target: CfgNode): Boolean =
  m.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { a =>
    a.lineNumber.getOrElse(Int.MinValue) > fromLine &&
      a.dominates.l.exists(_.id() == target.id()) &&
      a.argument.l.headOption.exists(lhs => fieldAccessTarget(lhs).contains((baseName, fieldName)))
  }

lazy val fieldFreeCalls: List[(Call, (String, String))] =
  freeCalls.flatMap(c => arg1(c).flatMap(fieldAccessTarget).map(t => (c, t)))

fieldFreeCalls.foreach { case (firstFree, target @ (baseName, fieldName)) =>
  val m = firstFree.method
  val firstLine = firstFree.lineNumber.getOrElse(Int.MinValue)
  val laterSameFieldFrees = fieldFreeCalls.filter { case (c, t) =>
    c.method == m && c.id() != firstFree.id() && t == target &&
      c.lineNumber.getOrElse(Int.MinValue) > firstLine
  }.sortBy(_._1.lineNumber.getOrElse(Int.MaxValue))
  laterSameFieldFrees.headOption.foreach { case (secondFree, _) =>
    if (cfgReaches(firstFree, secondFree) && !fieldReassignedBefore(m, baseName, fieldName, firstLine, secondFree)) {
      val secondLine = secondFree.lineNumber.getOrElse(-1)
      val summary = s"'$baseName.$fieldName' freed at line $firstLine, freed again at line $secondLine with no reset/reassignment found in between"
      emitFinding(firstFree.file.name.headOption.getOrElse("?"), firstLine, secondFree, m, summary)
    }
  }
}

def directFieldCopyTarget(a: Call): Option[((String, String), (String, String))] =
  if (a.name != "<operator>.assignment") None
  else
    for {
      lhs <- a.argument.l.headOption
      rhs <- a.argument.l.drop(1).headOption
      lhsTarget <- fieldAccessTarget(lhs)
      rhsTarget <- fieldAccessTarget(rhs)
    } yield (lhsTarget, rhsTarget)

def rhsAliasBrokenByReset(copyAssign: Call, rhsTarget: (String, String)): Boolean =
  copyAssign.method.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { reset =>
    reset.id() != copyAssign.id() &&
      reset.argument.l.headOption.flatMap(fieldAccessTarget).contains(rhsTarget) &&
      cfgReaches(copyAssign, reset)
  }

lazy val fieldCopyAssignments: List[(Call, ((String, String), (String, String)))] =
  cpg.call.filter(_.name == "<operator>.assignment").l.flatMap(a => directFieldCopyTarget(a).map(t => (a, t)))
    .filterNot { case (copyAssign, (_, rhsTarget)) => rhsAliasBrokenByReset(copyAssign, rhsTarget) }

lazy val fieldCopyIndex: Map[(String, String), List[((String, String), Call)]] =
  fieldCopyAssignments.flatMap { case (call, (t1, t2)) => List((t1, (t2, call)), (t2, (t1, call))) }
    .groupBy(_._1).view.mapValues(_.map(_._2)).toMap

lazy val fieldFreeCallsByTarget: Map[(String, String), List[Call]] =
  fieldFreeCalls.groupBy(_._2).view.mapValues(_.map(_._1)).toMap

fieldFreeCallsByTarget.foreach { case (target1 @ (base1, field1), frees1) =>
  fieldCopyIndex.getOrElse(target1, Nil).foreach { case (target2 @ (base2, field2), copyAssign) =>
    fieldFreeCallsByTarget.getOrElse(target2, Nil).foreach { secondFree =>
      frees1.foreach { firstFree =>
        if (firstFree.method != secondFree.method) {
          val firstLine = firstFree.lineNumber.getOrElse(Int.MinValue)
          val secondLine = secondFree.lineNumber.getOrElse(-1)
          val copyLine = copyAssign.lineNumber.getOrElse(-1)
          val summary = s"'$base1.$field1' freed at line $firstLine; aliased to '$base2.$field2' via a field copy at line $copyLine (${copyAssign.file.name.headOption.getOrElse("?")}); '$base2.$field2' freed again at line $secondLine in a different function (${secondFree.method.name}())"
          emitFinding(firstFree.file.name.headOption.getOrElse("?"), firstLine, secondFree, secondFree.method, summary)
        }
      }
    }
  }
}

val reallocEvidenceAllocNames = Set("malloc", "calloc", "realloc", "strdup", "wcsdup", "<operator>.new")
def fieldReallocatedAnywhere(m: Method, baseName: String, fieldName: String): Boolean =
  m.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { a =>
    a.argument.l.headOption.exists(lhs => fieldAccessTarget(lhs).contains((baseName, fieldName))) &&
      (a.argument.l.drop(1).headOption match {
        case Some(c: Call) => reallocEvidenceAllocNames.contains(c.name)
        case _ => false
      })
  }

def freedBySameInlinedStatement(call: Call, baseName: String, fieldName: String): Boolean =
  call.ast.isCall.name("<operator>.assignment").exists { a =>
    a.argument.l.headOption.exists(lhs => fieldAccessTarget(lhs).contains((baseName, fieldName)))
  }

fieldFreeCalls.foreach { case (firstFree, (baseName, fieldName)) =>
  val m = firstFree.method
  if (fieldReallocatedAnywhere(m, baseName, fieldName) && !freedBySameInlinedStatement(firstFree, baseName, fieldName)) {
    m.ast.isReturn.l
      .find(r => fieldPathAvoidsReset(baseName, fieldName, firstFree, r))
      .foreach { unsafeReturn =>
        val firstLine = firstFree.lineNumber.getOrElse(Int.MinValue)
        val returnLine = unsafeReturn.lineNumber.getOrElse(-1)
        val summary = s"'$baseName.$fieldName' freed at line $firstLine but left un-reset (no reassignment found) on a return path at line $returnLine - this function reallocates the same field on other paths, so a later call into it would free this already-freed pointer again"
        emitFinding(firstFree.file.name.headOption.getOrElse("?"), firstLine, unsafeReturn, m, summary)
      }
  }
}

cpg.call.l.foreach { call =>
  call.argument.l.foreach {
    case addr: Call if addr.name == "<operator>.addressOf" =>
      val argIdx = addr.argumentIndex
      addr.argument.l.headOption.collect { case i: Identifier => i }.foreach { targetIdent =>
        if ((resolvedCallees(call) ++ resolvedVirtualCallee(call) ++ resolvedStructFieldPointerCallees(call)).exists(callee => outputParamMayWriteFreed(callee, argIdx))) {
          val varName = targetIdent.name
          val m = call.method
          val callLine = call.lineNumber.getOrElse(Int.MinValue)
          val laterFreesInCaller = freeCalls.filter { c =>
            c.method == m &&
              (arg1(c) match { case Some(i: Identifier) => i.name == varName; case _ => false }) &&
              c.lineNumber.getOrElse(Int.MinValue) > callLine
          }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          laterFreesInCaller.headOption.foreach { secondFree =>
            val secondLine = secondFree.lineNumber.getOrElse(Int.MaxValue)
            if (!reassignedBefore(m, varName, callLine, secondFree)) {
              val summary = s"'$varName' possibly already freed inside ${call.name}() via its own output parameter at line $callLine (left un-reset on some path), freed again at line $secondLine with no reassignment found in between"
              emitFinding(call.file.name.headOption.getOrElse("?"), callLine, secondFree, m, summary)
            }
          }
        }
      }
    case _ => ()
  }
}

def releasedIdentArgs(c: Call): List[Identifier] =
  if (c.name == "free" || c.name == "<operator>.delete")
    arg1(c).collect { case i: Identifier => i }.toList
  else
    (resolvedCallees(c) ++ resolvedVirtualCallee(c)).flatMap(callee => wrapperFreedParamIndexFieldAware(callee).toList)
      .flatMap(idx => c.argument.l.collect { case i: Identifier if i.argumentIndex == idx => i })

def fieldNameOfAccess(e: AstNode): Option[String] = e match {
  case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
    c.argument.l.drop(1).headOption.map(_.code)
  case _ => None
}

def walkedFieldsOfIdent(i: Identifier): List[String] =
  i.method.ast.isCall.name("<operator>.assignment").l
    .filter(_.argument.l.headOption.exists { case l: Identifier => l.name == i.name; case _ => false })
    .flatMap(a => a.argument.l.drop(1).headOption.toList.flatMap(r => (r :: r.ast.l).flatMap(fieldNameOfAccess)))

lazy val listWalkReleasedFields: Set[String] =
  cpg.call.l.flatMap(c => releasedIdentArgs(c).flatMap(walkedFieldsOfIdent)).toSet

def fieldsWalkedIn(m: Method): Set[String] =
  m.ast.isCall.l.flatMap(c => releasedIdentArgs(c).flatMap(walkedFieldsOfIdent)).toSet

lazy val fieldLinkAssignments: List[(Call, String, String)] =
  cpg.call.name("<operator>.assignment").l.flatMap { a =>
    (a.argument.l.headOption.flatMap(fieldNameOfAccess), a.argument.l.drop(1).headOption) match {
      case (Some(f), Some(r: Identifier)) => Some((a, f, r.name))
      case _ => None
    }
  }

def producerMethods(i: Identifier): List[Method] =
  i.method.ast.isCall.name("<operator>.assignment").l
    .filter(_.argument.l.headOption.exists { case l: Identifier => l.name == i.name; case _ => false })
    .flatMap(_.argument.l.drop(1).headOption.toList.collect { case rc: Call => rc })
    .flatMap(rc => resolvedCallees(rc) ++ resolvedVirtualCallee(rc))

cpg.call.l.foreach { c =>
  releasedIdentArgs(c).foreach { i =>
    val m = c.method
    val producers = producerMethods(i).map(_.fullName).toSet
    fieldLinkAssignments.filter { case (link, f, rname) => rname == i.name && listWalkReleasedFields.contains(f) && producers.contains(link.method.fullName) }.foreach { case (link, f, _) =>
      val unlinkedInMethod = m.ast.isCall.name("<operator>.assignment").l.exists(_.argument.l.headOption.flatMap(fieldNameOfAccess).contains(f))
      if (!unlinkedInMethod && !fieldsWalkedIn(m).contains(f)) {
        val linkLine = link.lineNumber.getOrElse(-1)
        val summary = s"'${i.name}' released at line ${c.lineNumber.getOrElse(-1)} while still linked into '->$f' (linked at line $linkLine), and '->$f' is released recursively elsewhere - freed again by that walk"
        emitFinding(c.file.name.headOption.getOrElse("?"), linkLine, c, m, summary)
      }
    }
  }
}

def fieldBaseCode(e: AstNode): Option[String] = e match {
  case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
    c.argument.l.headOption.map(_.code)
  case _ => None
}

def siblingAliasBrokenByReset(a: Call, rhsBase: String, rhsField: String): Boolean =
  a.method.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { reset =>
    reset.id() != a.id() &&
      reset.argument.l.headOption.exists(lhs => fieldBaseCode(lhs).contains(rhsBase) && fieldNameOfAccess(lhs).contains(rhsField)) &&
      cfgReaches(a, reset)
  }

lazy val siblingAliasPairs: Set[(String, String)] = cpg.call.name("<operator>.assignment").l.flatMap { a =>
  (a.argument.l.headOption, a.argument.l.drop(1).headOption) match {
    case (Some(lhs), Some(rhs)) =>
      (fieldNameOfAccess(lhs), fieldBaseCode(lhs), fieldNameOfAccess(rhs), fieldBaseCode(rhs)) match {
        case (Some(f1), Some(b1), Some(f2), Some(b2)) if b1 == b2 && f1 != f2 && !siblingAliasBrokenByReset(a, b2, f2) =>
          List((f1, f2), (f2, f1))
        case _ => Nil
      }
    case _ => Nil
  }
}.toSet

def aliasedFieldsOf(f: String): Set[String] = {
  var reach = Set(f)
  var frontier = List(f)
  while (frontier.nonEmpty) {
    val next = frontier.flatMap(x => siblingAliasPairs.filter(_._1 == x).map(_._2)).filterNot(reach.contains)
    reach ++= next
    frontier = next
  }
  reach
}

def fieldReleasesIn(m: Method): List[(Call, String, String)] =
  m.ast.isCall.l.filter(c => c.name.toLowerCase.contains("free") || c.name.contains("CLEAR")).flatMap { c =>
    c.argument.l.headOption.flatMap { a =>
      for { b <- fieldBaseCode(a); f <- fieldNameOfAccess(a) } yield (c, b, f)
    }.toList
  }

cpg.method.l.foreach { m =>
  val releases = fieldReleasesIn(m)
  val assigns = m.ast.isCall.name("<operator>.assignment").l
  for {
    (r1, b1, f1) <- releases
    (r2, b2, f2) <- releases
    if b1 == b2 && f1 != f2 && aliasedFieldsOf(f1).contains(f2)
    l1 = r1.lineNumber.getOrElse(-1)
    l2 = r2.lineNumber.getOrElse(-1)
    if l1 < l2
    if !assigns.exists { a =>
      val al = a.lineNumber.getOrElse(-1)
      al > l1 && al < l2 && a.argument.l.headOption.exists(lhs => fieldBaseCode(lhs).contains(b2) && fieldNameOfAccess(lhs).contains(f2))
    }
  } {
    val summary = s"'$b2->$f2' released at line $l2 aliases '$b1->$f1', already released at line $l1 - the same block is freed twice"
    emitFinding(r2.file.name.headOption.getOrElse("?"), l2, r2, m, summary)
  }
}

emitter.close()
LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
