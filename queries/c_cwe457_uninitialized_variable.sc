// CWE-457: use of uninitialized variable.
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, CfgNode, ControlStructure, Expression, Identifier, Literal, Local, Method}
import CheckerCommon._
import CheckerDSL._

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def recordUninitAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "uninit_read_safety", question)
  (identName, sinkLine)
}

def emitFinding(sourceFile: String, sourceLine: Int, sinkNode: AstNode, sinkMethod: Method, summary: String): Unit = {
  val sourceStep = FlowStep(sourceFile, sourceLine, sourceLine, sourceLine, sinkMethod.name, "")
  val sinkStep = FlowStep.ofWidened(sinkNode, sinkMethod)
  emitter.emit(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary))
}
def emitFindingOracleGated(sourceFile: String, sourceLine: Int, sinkNode: AstNode, sinkMethod: Method, summary: String, oracleKey: (String, Int)): Unit = {
  val sourceStep = FlowStep(sourceFile, sourceLine, sourceLine, sourceLine, sinkMethod.name, "")
  val sinkStep = FlowStep.ofWidened(sinkNode, sinkMethod)
  emitter.emitOracleGated(Medium, sourceStep, sinkStep, List(sinkStep), Some(summary), Map.empty, oracleKey)
}

def isAssignTarget(i: Identifier): Boolean = i.inCall.l.exists { c =>
  c.name == "<operator>.assignment" && c.argument.l.headOption.exists(_.id() == i.id())
}

def isAddressOfOperand(i: Identifier): Boolean = i.inCall.l.exists { c =>
  c.name == "<operator>.addressOf" && c.argument.l.headOption.exists(_.id() == i.id())
}

def resolvesToArrayOrPointer(typeFullName: String): Boolean = {
  if (typeFullName.contains("*") || typeFullName.contains("[")) true
  else {
    val stripped = typeFullName.replace("*", "").trim
    cpg.typeDecl.filter(_.fullName == stripped).headOption.flatMap(_.aliasTypeFullName)
      .exists(a => a.contains("*") || a.contains("["))
  }
}

lazy val macroOutputPositions: Map[String, Set[Int]] = Map(
  "c2l" -> Set(2), "c2ln" -> Set(2, 3),
  "n2l" -> Set(2), "n2l8" -> Set(2), "n2ln" -> Set(2, 3), "n2l3" -> Set(2),
  "n2s" -> Set(2), "l3n2" -> Set(2),
  "va_start" -> Set(1), "va_copy" -> Set(1),
  "GETCHARINCTEST" -> Set(1),
  "TOKEN_INIT" -> Set(1), "STREAM_START_TOKEN_INIT" -> Set(1), "STREAM_END_TOKEN_INIT" -> Set(1),
  "ALIAS_TOKEN_INIT" -> Set(1), "ANCHOR_TOKEN_INIT" -> Set(1), "TAG_TOKEN_INIT" -> Set(1),
  "SCALAR_TOKEN_INIT" -> Set(1), "VERSION_DIRECTIVE_TOKEN_INIT" -> Set(1), "TAG_DIRECTIVE_TOKEN_INIT" -> Set(1),
  "EVENT_INIT" -> Set(1), "STREAM_START_EVENT_INIT" -> Set(1), "STREAM_END_EVENT_INIT" -> Set(1),
  "DOCUMENT_START_EVENT_INIT" -> Set(1), "DOCUMENT_END_EVENT_INIT" -> Set(1), "ALIAS_EVENT_INIT" -> Set(1),
  "SCALAR_EVENT_INIT" -> Set(1), "SEQUENCE_START_EVENT_INIT" -> Set(1), "SEQUENCE_END_EVENT_INIT" -> Set(1),
  "MAPPING_START_EVENT_INIT" -> Set(1), "MAPPING_END_EVENT_INIT" -> Set(1), "DOCUMENT_INIT" -> Set(1),
  "NODE_INIT" -> Set(1), "SCALAR_NODE_INIT" -> Set(1), "SEQUENCE_NODE_INIT" -> Set(1), "MAPPING_NODE_INIT" -> Set(1),
  "BUFFER_INIT" -> Set(2), "STRING_INIT" -> Set(2), "STACK_INIT" -> Set(2), "QUEUE_INIT" -> Set(2),
  "getlstr" -> Set(2), "pushvfstring" -> Set(2, 4)
)

def isMacroOutputArg(i: Identifier): Boolean = i.astParent match {
  case call: Call if macroOutputPositions.contains(call.name) =>
    val argIdx = call.argument.l.indexWhere(_.id() == i.id()) + 1
    macroOutputPositions(call.name).contains(argIdx)
  case _ => false
}

val resolveMethodByFullNameMemo: scala.collection.mutable.Map[String, Option[Method]] = scala.collection.mutable.Map.empty
def resolveMethodByFullName(fullName: String): Option[Method] =
  resolveMethodByFullNameMemo.getOrElseUpdate(fullName,
    cpg.method.filter(_.fullName == fullName).headOption)

def isNonConstArrayOutputParam(i: Identifier): Boolean = i.astParent match {
  case call: Call if !call.name.startsWith("<operator>") =>
    val argIdx = call.argument.l.indexWhere(_.id() == i.id())
    argIdx >= 0 && resolveMethodByFullName(call.methodFullName).exists { callee =>
      callee.parameter.filter(_.index == argIdx + 1).headOption.exists { p =>
        !p.code.trim.startsWith("const ") && resolvesToArrayOrPointer(p.typeFullName)
      }
    }
  case _ => false
}

def isFieldAssignBase(i: Identifier): Boolean = {
  def isAssignmentTargetOf(fa: Call): Boolean = fa.astParent match {
    case assign: Call if assign.name == "<operator>.assignment" => assign.argument.l.headOption.exists(_.id() == fa.id())
    case _ => false
  }
  i.astParent match {
    case fa: Call if (fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess") &&
      fa.argument.l.headOption.exists(_.id() == i.id()) =>
      isAssignmentTargetOf(fa)
    case idxAccess: Call if idxAccess.name == "<operator>.indirectIndexAccess" &&
      idxAccess.argument.l.headOption.exists(_.id() == i.id()) =>
      idxAccess.astParent match {
        case fa: Call if (fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess") &&
          fa.argument.l.headOption.exists(_.id() == idxAccess.id()) =>
          isAssignmentTargetOf(fa)
        case _ => false
      }
    case _ => false
  }
}

def isStaticLocal(loc: Local): Boolean = """\bstatic\b""".r.findFirstIn(loc.code).isDefined

lazy val globallyInitializedNames: Set[String] =
  cpg.call.name("<operator>.assignment").l
    .filter(c => Option(c.method).exists(_.name == "<global>"))
    .flatMap(_.argument.l.headOption)
    .collect { case i: Identifier => i.name }
    .toSet

val knownNonLocalGlobalNames: Set[String] = Set(
  "this", "stderr", "stdout", "stdin", "errno", "environ",
  "optarg", "optind", "opterr", "optopt",
  "EXIT_FAILURE", "EXIT_SUCCESS", "NULL", "RAND_MAX", "CHAR_BIT",
  "INT_MAX", "INT_MIN", "UINT_MAX", "LONG_MAX", "LONG_MIN"
)

val globalConstMemo: scala.collection.mutable.Map[String, Option[Int]] = scala.collection.mutable.Map.empty
lazy val assignmentsByTargetName: Map[String, List[Call]] =
  cpg.call.name("<operator>.assignment").l.flatMap(a => a.argument.l.headOption.collect { case i: Identifier => (i.name, a) }).groupBy(_._1).view.mapValues(_.map(_._2)).toMap
def globalConstValue(name: String): Option[Int] = globalConstMemo.getOrElseUpdate(name, {
  val assigns = assignmentsByTargetName.getOrElse(name, Nil)
  val vals = assigns.map(a => a.argument.l.drop(1).headOption.collect { case l: Literal => l }.flatMap(l => scala.util.Try(l.code.trim.stripSuffix("L").stripSuffix("U").toInt).toOption))
  if (assigns.nonEmpty && vals.forall(_.isDefined) && vals.flatten.toSet.size == 1) vals.head else None
})
val constReturnMemo: scala.collection.mutable.Map[Long, Option[Int]] = scala.collection.mutable.Map.empty
def constReturnOfMethod(m: Method): Option[Int] = constReturnMemo.getOrElseUpdate(m.id(), {
  val rets = m.ast.isReturn.l
  val vals = rets.map(r => r.astChildren.l.collectFirst { case l: Literal => l }.flatMap(l => scala.util.Try(l.code.trim.stripSuffix("L").stripSuffix("U").toInt).toOption))
  if (rets.nonEmpty && vals.forall(_.isDefined) && vals.flatten.toSet.size == 1) vals.head else None
})
def constReturnValue(c: Call): Option[Int] = {
  val callees = c.callee.l.filterNot(_.isExternal)
  val vals = callees.map(constReturnOfMethod)
  if (callees.nonEmpty && vals.forall(_.isDefined) && vals.flatten.toSet.size == 1) vals.head else None
}
def cheapInt(e: Expression): Option[Int] =
  CapacityResolution.foldConstExpr(e.code).filter(v => v >= Int.MinValue && v <= Int.MaxValue).map(_.toInt)

def isGlobalIdent(e: Identifier): Boolean = e.code.startsWith("<global> ")
def constIntOf(e: Expression): Option[Int] = e match {
  case l: Literal => scala.util.Try(l.code.trim.stripSuffix("L").stripSuffix("U").toInt).toOption
  case i: Identifier if isGlobalIdent(i) => globalConstValue(i.name)
  case c: Call if c.argument.l.isEmpty && !c.name.startsWith("<operator>") => constReturnValue(c)
  case _ => None
}
val constCondMemo: scala.collection.mutable.Map[Long, Option[Boolean]] = scala.collection.mutable.Map.empty
def constCond(e: Expression): Option[Boolean] = constCondMemo.getOrElseUpdate(e.id(), e match {
  case l: Literal =>
    val c = l.code.trim
    if (c == "true") Some(true) else if (c == "false") Some(false) else constIntOf(l).map(_ != 0)
  case i: Identifier if isGlobalIdent(i) => globalConstValue(i.name).map(_ != 0)
  case c: Call if c.argument.l.isEmpty && !c.name.startsWith("<operator>") => constReturnValue(c).map(_ != 0)
  case c: Call if c.name == "<operator>.logicalNot" && c.argument.l.size == 1 => constCond(c.argument(1)).map(!_)
  case c: Call if c.argument.l.size == 2 =>
    val op: Option[(Int, Int) => Boolean] = c.name match {
      case "<operator>.equals" => Some(_ == _)
      case "<operator>.notEquals" => Some(_ != _)
      case "<operator>.lessThan" => Some(_ < _)
      case "<operator>.lessEqualsThan" => Some(_ <= _)
      case "<operator>.greaterThan" => Some(_ > _)
      case "<operator>.greaterEqualsThan" => Some(_ >= _)
      case _ => None
    }
    for { f <- op; a <- constIntOf(c.argument(1)); b <- constIntOf(c.argument(2)) } yield f(a, b)
  case _ => None
})

case class FeasibilityInfo(hasConstIf: Boolean, constTripLoops: Map[Long, (Set[Long], Set[Long])])
val feasibilityMemo: scala.collection.mutable.Map[Long, FeasibilityInfo] = scala.collection.mutable.Map.empty
val trueArmIdsMemo: scala.collection.mutable.Map[Long, Set[Long]] = scala.collection.mutable.Map.empty
val falseArmIdsMemo: scala.collection.mutable.Map[Long, Set[Long]] = scala.collection.mutable.Map.empty
val trueArmNonEmptyMemo: scala.collection.mutable.Map[Long, Boolean] = scala.collection.mutable.Map.empty
val deadNodeMemo: scala.collection.mutable.Map[Long, Boolean] = scala.collection.mutable.Map.empty

def feasibilityOf(m: Method): FeasibilityInfo = feasibilityMemo.getOrElseUpdate(m.id(), {
  val cstructs = m.ast.isControlStructure.l
  val hasConstIf = cstructs.exists(cs => cs.controlStructureType == "IF" &&
    cs.condition.headOption.exists { case e: Expression => constCond(e).isDefined; case _ => false })
  val constTrip: Map[Long, (Set[Long], Set[Long])] = cstructs.filter(_.controlStructureType == "FOR").flatMap { cs =>
    val kids = cs.astChildren.l.sortBy(_.order)
    if (kids.size >= 4) {
      val init = kids(0); val cond = kids(1)
      val initVal: Option[(String, Int)] = init.ast.isCall.name("<operator>.assignment").l.headOption.flatMap { a =>
        for {
          n <- a.argument.l.headOption.collect { case i: Identifier => i.name }
          v <- a.argument.l.drop(1).headOption.flatMap(cheapInt)
        } yield (n, v)
      }
      val runsAtLeastOnce = (cond, initVal) match {
        case (c: Call, Some((n, a))) if (c.name == "<operator>.lessThan" || c.name == "<operator>.lessEqualsThan") && c.argument.l.size == 2 =>
          c.argument.l.headOption.exists { case i: Identifier => i.name == n; case _ => false } &&
            c.argument.l.lift(1).flatMap(cheapInt).exists(b => if (c.name == "<operator>.lessThan") a < b else a <= b)
        case _ => false
      }
      if (runsAtLeastOnce) {
        var first: AstNode = cond
        var descending = true
        while (descending) {
          first match {
            case c: Call if c.argument.l.nonEmpty => first = c.argument.l.head
            case _ => descending = false
          }
        }
        Some(first.id().toLong -> ((init.ast.id.toSet, cs.ast.id.toSet)))
      } else None
    } else None
  }.toMap
  FeasibilityInfo(hasConstIf, constTrip)
})

def isDeadNode(n: CfgNode): Boolean = deadNodeMemo.getOrElseUpdate(n.id(), {
  var current: AstNode = n
  var dead = false
  var steps = 0
  while (!dead && steps < 40) {
    steps += 1
    scala.util.Try(current.astParent).toOption match {
      case Some(cs: ControlStructure) if cs.controlStructureType == "IF" =>
        cs.condition.headOption.flatMap { case e: Expression => constCond(e); case _ => None } match {
          case Some(true) => if (falseArmIdsMemo.getOrElseUpdate(cs.id(), cs.whenFalse.ast.id.toSet).contains(current.id())) dead = true
          case Some(false) => if (trueArmIdsMemo.getOrElseUpdate(cs.id(), cs.whenTrue.ast.id.toSet).contains(current.id())) dead = true
          case None => ()
        }
        current = cs
      case Some(_: Method) | None => steps = 99
      case Some(parent) => current = parent
    }
  }
  dead
})

def isInfeasibleEdge(pred: CfgNode, succ: CfgNode, info: FeasibilityInfo, read: CfgNode): Boolean = {
  val viaConstIf = info.hasConstIf && (pred match {
    case cond: Expression =>
      scala.util.Try(cond.astParent).toOption match {
        case Some(cs: ControlStructure) if cs.controlStructureType == "IF" && cs.condition.headOption.exists(_.id() == cond.id()) =>
          val inTrue = trueArmIdsMemo.getOrElseUpdate(cs.id(), cs.whenTrue.ast.id.toSet).contains(succ.id())
          val inFalse = falseArmIdsMemo.getOrElseUpdate(cs.id(), cs.whenFalse.ast.id.toSet).contains(succ.id())
          lazy val trueArmHasNodes = trueArmNonEmptyMemo.getOrElseUpdate(cs.id(),
            cs.whenTrue.ast.isCall.nonEmpty || cs.whenTrue.ast.isIdentifier.nonEmpty || cs.whenTrue.ast.isLiteral.nonEmpty || cs.whenTrue.ast.isReturn.nonEmpty)
          constCond(cond) match {
            case Some(true) => inFalse || (trueArmHasNodes && !inTrue)
            case Some(false) => inTrue
            case None => false
          }
        case _ => false
      }
    case _ => false
  })
  viaConstIf || info.constTripLoops.get(succ.id()).exists { case (initIds, loopIds) => initIds.contains(pred.id()) && !loopIds.contains(read.id()) }
}

def isMacroWriteNode(n: CfgNode, writeIds: Set[Long]): Boolean = n match {
  case c: Call if c.dispatchType == "INLINED" => c.ast.toList.exists(d => writeIds.contains(d.id()))
  case _ => false
}

def isMacroArgumentPhantomRead(i: Identifier): Boolean = i.inCall.l.exists { c =>
  c.dispatchType == "INLINED" && c.argument.l.exists(_.id() == i.id()) &&
    c.ast.isCall.name("<operator>.assignment").l.exists { a =>
      a.argument.l.headOption.collect { case id: Identifier => id.name }.contains(i.name)
    }
}

def isDefinitelyInitialized(read: CfgNode, writeIds: Set[Long]): Boolean = {
  val feasibility = feasibilityOf(read.method)
  def isWriteNode(n: CfgNode): Boolean = writeIds.contains(n.id()) || isMacroWriteNode(n, writeIds)
  var seen = Set(read.id())
  var frontier: List[CfgNode] = List(read)
  var reachedEntryWithoutWrite = false
  var steps = 0
  while (frontier.nonEmpty && !reachedEntryWithoutWrite && steps < 20000) {
    steps += 1
    val next = scala.collection.mutable.ListBuffer[CfgNode]()
    for (node <- frontier) {
      val preds = node.cfgPrev.l
      if (preds.isEmpty) {
        reachedEntryWithoutWrite = true
      } else {
        for (p <- preds) {
          if (!isWriteNode(p) && !seen.contains(p.id()) &&
              !(feasibility.hasConstIf && isDeadNode(p)) && !isInfeasibleEdge(p, node, feasibility, read)) {
            seen = seen + p.id()
            next += p
          }
        }
      }
    }
    frontier = next.toList
  }
  if (!reachedEntryWithoutWrite) return true

  read.dominatedBy.toList.exists(isWriteNode)
}

val predefinedIdentifiers = Set("__func__", "__FUNCTION__")

val builtinTypeWords = Set("int", "char", "short", "long", "float", "double", "unsigned", "signed", "void", "wchar_t",
  "size_t", "bool", "_Bool", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "intptr_t", "uintptr_t")
lazy val declaredTypeNames: Set[String] =
  cpg.typeDecl.filter(t => !t.isExternal && (t.member.nonEmpty || t.aliasTypeFullName.isDefined)).name.l.toSet
def isTypeNameLocal(l: Local): Boolean = builtinTypeWords.contains(l.name) || declaredTypeNames.contains(l.name) ||
  l.typeFullName.replace("*", "").trim == l.name

def isParameterShadowLocal(l: Local): Boolean = l.code == l.name && l.method.parameter.nameExact(l.name).nonEmpty

def isExternalFunctionPhantomLocal(l: Local): Boolean = l.code == l.name && cpg.method.nameExact(l.name).nonEmpty

def astAncestorIds(n: AstNode): Set[Long] = {
  var out = Set.empty[Long]
  var cur: Option[AstNode] = n._astIn.headOption.collect { case a: AstNode => a }
  var guard = 0
  while (cur.isDefined && guard < 400) {
    out += cur.get.id(); guard += 1
    cur = cur.get match { case _: Method => None; case a => a._astIn.headOption.collect { case b: AstNode => b } }
  }
  out
}
def sameNameLocalsIn(m: Method, name: String): List[Local] = m.local.nameExact(name).l
def refsToThisLocal(i: Identifier, loc: Local): Boolean = {
  val refs = i.refsTo.l
  if (refs.nonEmpty) refs.collectFirst { case l: Local if l.id() == loc.id() => true }.isDefined
  else {
    val siblings = sameNameLocalsIn(i.method, i.name)
    if (siblings.size <= 1) true
    else {
      val anc = astAncestorIds(i)
      val enclosing = siblings.flatMap(l => l._astIn.headOption.collect { case b: AstNode if anc.contains(b.id()) => (l, astAncestorIds(b).size) })
      if (enclosing.isEmpty) true else enclosing.maxBy(_._2)._1.id() == loc.id()
    }
  }
}

def enclosingTypeFullNameFromMethodFullName(fullName: String): Option[String] = {
  val nameNoSig = fullName.takeWhile(_ != ':')
  val idx = nameNoSig.lastIndexOf('.')
  if (idx > 0) Some(nameNoSig.substring(0, idx)) else None
}

def isImplicitMemberShadowLocal(l: Local): Boolean =
  l.method.typeDecl.member.nameExact(l.name).nonEmpty ||
    l.method.fullName.headOption.flatMap(enclosingTypeFullNameFromMethodFullName)
      .exists(cls => cpg.typeDecl.fullNameExact(cls).member.nameExact(l.name).nonEmpty)

def isCatchOrReferenceLocal(l: Local): Boolean =
  (scala.util.Try(l.astParent).toOption match {
    case Some(cs: ControlStructure) => cs.controlStructureType == "CATCH"
    case _ => false
  }) || l.typeFullName.trim.endsWith("&")
val accessChainOps = Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess",
  "<operator>.indirectIndexAccess", "<operator>.indexAccess")
val fieldChainOps = Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess")
def isArrayTypedIdent(i: Identifier): Boolean = i.typeFullName.contains("[")
def accessChainTop(i: Identifier): Option[(Expression, Boolean)] = {
  var cur: Expression = i; var hops = 0; var sawField = false; var go = true
  while (go && hops < 8) {
    scala.util.Try(cur.astParent).toOption match {
      case Some(c: Call) if accessChainOps.contains(c.name) && c.argument.l.headOption.exists(_.id() == cur.id()) =>
        if (fieldChainOps.contains(c.name)) sawField = true
        cur = c; hops += 1
      case _ => go = false
    }
  }
  if (hops >= 1 && (sawField || isArrayTypedIdent(i))) Some((cur, sawField)) else None
}
def isChainAssignBase(i: Identifier): Boolean = accessChainTop(i).exists { case (top, _) =>
  scala.util.Try(top.astParent).toOption match {
    case Some(a: Call) => a.name == "<operator>.assignment" && a.argument.l.headOption.exists(_.id() == top.id())
    case _ => false
  }
}
def isMemberAddressOf(i: Identifier): Boolean =
  (scala.util.Try(i.astParent).toOption match {
    case Some(c: Call) => c.name == "<operator>.fieldAccess" || (c.name == "<operator>.indirectIndexAccess" && isArrayTypedIdent(i))
    case _ => false
  }) && accessChainTop(i).exists { case (top, _) =>
    scala.util.Try(top.astParent).toOption match {
      case Some(a: Call) => a.name == "<operator>.addressOf" && a.argument.l.headOption.exists(_.id() == top.id())
      case _ => false
    }
  }
lazy val bodyMethodsByName: Map[String, List[Method]] =
  cpg.method.filterNot(_.isExternal).filter(_.block.astChildren.nonEmpty).l.groupBy(_.name)
def isNonConstRefParam(p: MethodParameterIn): Boolean = {
  val t = p.typeFullName.trim
  t.endsWith("&") && !t.endsWith("&&") && !p.code.contains("const")
}
val calleeWritesParamMemo = scala.collection.mutable.Map.empty[(Long, Int), Boolean]
def calleeWritesRefParam(m: Method, pos: Int): Boolean = calleeWritesParamMemo.getOrElseUpdate((m.id(), pos), {
  m.parameter.index(pos).l.headOption.exists { p =>
    isNonConstRefParam(p) && m.ast.isIdentifier.nameExact(p.name).l.exists { id =>
      isAssignTarget(id) || isAddressOfOperand(id) || isFieldAssignBase(id) || isChainAssignBase(id) ||
        (scala.util.Try(id.astParent).toOption match {
          case Some(c: Call) => !c.name.startsWith("<operator>") && c.argument.l.exists(_.id() == id.id())
          case _ => false
        })
    }
  }
})
def isRefOutArgWrittenByCallee(i: Identifier): Boolean = scala.util.Try(i.astParent).toOption match {
  case Some(c: Call) if !c.name.startsWith("<operator>") && c.argument.l.exists(_.id() == i.id()) && i.argumentIndex >= 1 =>
    val pos = i.argumentIndex
    val direct = c.callee.l.filterNot(_.isExternal).filter(_.block.astChildren.nonEmpty)
    val cands = (if (direct.nonEmpty) direct else bodyMethodsByName.getOrElse(c.name, Nil))
      .filter(_.parameter.index(pos).nonEmpty)
    cands.nonEmpty && cands.size <= 8 && cands.forall(m => calleeWritesRefParam(m, pos))
  case _ => false
}
def isRound15Write(i: Identifier): Boolean = isChainAssignBase(i) || isMemberAddressOf(i) || isRefOutArgWrittenByCallee(i)

val locals = cpg.local
  .filterNot(_.closureBindingId.isDefined)
  .filterNot(isTypeNameLocal)
  .filterNot(isParameterShadowLocal)
  .filterNot(isImplicitMemberShadowLocal)
  .filterNot(isExternalFunctionPhantomLocal)
  .filterNot(l => l.typeFullName == "ANY" || l.code.startsWith("<unknown>") || !l.code.contains(l.name) || predefinedIdentifiers.contains(l.name) || l.code.startsWith("<global>"))
  .filterNot(isStaticLocal)
  .filterNot(isCatchOrReferenceLocal)
  .l

def isInsideSizeofBoundedWalk(start: AstNode): Boolean = {
  var current = start
  var steps = 0
  var found = false
  while (steps < 10 && !found) {
    steps += 1
    current.astParent match {
      case sz: Call if sz.name == "<operator>.sizeOf" => found = true
      case next: Call if next.name == "<operator>.indirection" || next.name == "<operator>.fieldAccess" ||
        next.name == "<operator>.indirectFieldAccess" || next.name == "<operator>.cast" => current = next
      case _ => steps = 10
    }
  }
  found
}

def isTypeUse(i: Identifier): Boolean = scala.util.Try(i.astParent).toOption match {
  case Some(c: Call) if c.name == "<operator>.sizeOf" => true
  case Some(c: Call) if c.name == "<operator>.cast" => c.argument.l.headOption.exists(_.id() == i.id())
  case Some(_: Call) if isInsideSizeofBoundedWalk(i) => true
  case _ => false
}

def hasUnparsedParameterNames(m: Method): Boolean = m.parameter.name("").nonEmpty

def isBisonGeneratedParser(m: Method): Boolean =
  m.name == "yyparse" || m.name.endsWith("yyparse") ||
    (m.local.nameExact("yyvsp").nonEmpty && m.local.nameExact("yyssp").nonEmpty)

lazy val typesWithConstructor: Set[String] =
  cpg.typeDecl.filterNot(_.isExternal).l.filter(t => t.name.nonEmpty && t.method.name.l.contains(t.name))
    .flatMap(t => List(t.fullName, t.name)).toSet
val stdConstructedClasses = Set("string", "wstring", "u16string", "u32string", "basic_string", "string_view", "vector",
  "map", "multimap", "set", "multiset", "unordered_map", "unordered_set", "unordered_multimap", "unordered_multiset",
  "list", "forward_list", "deque", "queue", "stack", "priority_queue", "unique_ptr", "shared_ptr", "weak_ptr",
  "optional", "function", "stringstream", "ostringstream", "istringstream", "ifstream", "ofstream", "fstream",
  "mutex", "recursive_mutex", "condition_variable", "thread", "bitset", "pair", "tuple", "complex", "variant", "any",
  "regex", "smatch", "cmatch", "locale", "error_code")
def isConstructedCppLocal(l: Local): Boolean = {
  val t = l.typeFullName.replaceAll("\\b(const|volatile)\\b", "").replaceAll("<.*>", "").trim
  !t.contains("*") && !t.contains("[") && !t.contains("&") && (
    typesWithConstructor.contains(t) ||
      ((t.startsWith("std.") || t.startsWith("std::")) && stdConstructedClasses.contains(t.split("[.:]").last))
  )
}

val scopeQualAfter = java.util.regex.Pattern.compile("\\s*(<[^;{}()]{0,200}>)?\\s*::")
def isScopeQualifierLocal(name: String, m: Method): Boolean = {
  val code = m.code
  val q = java.util.regex.Pattern.quote(name)
  val all = s"(?<![A-Za-z0-9_])$q(?![A-Za-z0-9_])".r.findAllMatchIn(code).toList
  def qualifiedBefore(start: Int): Boolean = {
    var i = start - 1
    while (i >= 0 && Character.isWhitespace(code.charAt(i))) i -= 1
    i >= 1 && code.charAt(i) == ':' && code.charAt(i - 1) == ':'
  }
  all.nonEmpty && all.forall { mt =>
    scopeQualAfter.matcher(code).region(mt.end, code.length).lookingAt() || qualifiedBefore(mt.start)
  }
}

def flattenLogical(e: Expression, op: String): List[Expression] = e match {
  case c: Call if c.name == op => c.argument.l.flatMap(a => flattenLogical(a, op))
  case _ => List(e)
}
case class ScCond(root: Call, op: String, cleanIds: Set[Long], rootIds: Set[Long], thenIds: Set[Long], exits: Boolean)
val scCondCache = scala.collection.mutable.Map[Long, List[ScCond]]()
def scConds(m: Method): List[ScCond] = scCondCache.getOrElseUpdate(m.id(),
  m.ast.isControlStructure.filter(cs => cs.controlStructureType == "IF" || cs.controlStructureType == "WHILE").l.flatMap { cs =>
    cs.condition.l.headOption.toList.collect {
      case root: Call if root.name == "<operator>.logicalOr" || root.name == "<operator>.logicalAnd" =>
        val nestedSc = Set("<operator>.logicalOr", "<operator>.logicalAnd", "<operator>.conditional")
        val cleanIds = flattenLogical(root, root.name)
          .filterNot(p => p.ast.isCall.exists(c => nestedSc.contains(c.name) || c.dispatchType == "INLINED"))
          .flatMap(_.ast.isIdentifier.map(_.id())).toSet
        val thenAst = cs.whenTrue.ast.l
        val exits = cs.controlStructureType == "IF" && (thenAst.exists(_.isInstanceOf[Return]) ||
          thenAst.collect { case c: ControlStructure => c.controlStructureType }.exists(t => t == "GOTO" || t == "BREAK" || t == "CONTINUE"))
        ScCond(root, root.name, cleanIds, root.ast.map(_.id()).toSet, thenAst.map(_.id()).toSet, exits)
    }
  })
def chainNodesAbove(w: AstNode, root: Call, op: String): List[Call] = {
  var out = List.empty[Call]
  var cur: Option[AstNode] = w._astIn.headOption.collect { case a: AstNode => a }
  var guard = 0
  while (cur.isDefined && guard < 200) {
    guard += 1
    cur.get match {
      case c: Call if c.id() == root.id() => out = c :: out; cur = None
      case c: Call if c.name == op => out = c :: out; cur = c._astIn.headOption.collect { case a: AstNode => a }
      case a => cur = a._astIn.headOption.collect { case b: AstNode => b }
    }
  }
  out
}
def shortCircuitWriteRoots(writes: List[Identifier]): List[(Long, CfgNode => Boolean)] =
  writes.flatMap { w =>
    scConds(w.method).filter(_.cleanIds.contains(w.id())).flatMap { sc =>
      val inner = chainNodesAbove(w, sc.root, sc.op).map { l =>
        val lIds = l.ast.map(_.id()).toSet
        (l.id(), (r: CfgNode) => sc.rootIds.contains(r.id()) && !lIds.contains(r.id()))
      }
      val outer =
        if (sc.op == "<operator>.logicalOr" && sc.exits) List((sc.root.id(), (r: CfgNode) => !sc.thenIds.contains(r.id()) && !sc.rootIds.contains(r.id())))
        else if (sc.op == "<operator>.logicalAnd") List((sc.root.id(), (r: CfgNode) => sc.thenIds.contains(r.id())))
        else Nil
      inner ++ outer
    }
  }

locals.filterNot(loc => globallyInitializedNames.contains(loc.name) || knownNonLocalGlobalNames.contains(loc.name)).foreach { loc =>
  loc.method.headOption.filterNot(hasUnparsedParameterNames).filterNot(isBisonGeneratedParser).foreach { m =>
  val name = loc.name
  val allUses = m.ast.isIdentifier.nameExact(name).filter(i => refsToThisLocal(i, loc)).l
  val writes = allUses.filter(i => isAssignTarget(i) || isAddressOfOperand(i) || isFieldAssignBase(i) || isNonConstArrayOutputParam(i) || isMacroOutputArg(i) || isRound15Write(i))
  val reads = allUses.filterNot(isTypeUse).filterNot(i => isAssignTarget(i) || isAddressOfOperand(i) || isFieldAssignBase(i) || isNonConstArrayOutputParam(i) || isMacroOutputArg(i) || isMacroArgumentPhantomRead(i) || isRound15Write(i))
  val writeIds = writes.map(_.id()).toSet
  val scRoots = shortCircuitWriteRoots(writes)

  reads.filterNot(r => isDefinitelyInitialized(r, writeIds ++ scRoots.collect { case (root, credited) if credited(r) => root }))
    .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    .headOption
    .foreach { firstRead =>
      val readLine = firstRead.lineNumber.getOrElse(-1)
      val question = s"'$name' is declared with no initializer and read at line $readLine - this checker's own " +
        s"structural write-recognition found no assignment, address-of, field-write, or other recognized write to " +
        s"'$name' on any path from function entry to this read, but it only recognizes a fixed, explicit set of " +
        s"write mechanisms (plain assignment, &-passed output argument, per-field struct writes, a few hardcoded " +
        s"macro output positions) - is '$name' actually initialized before this read anyway, through some OTHER " +
        s"mechanism visible in this function (e.g. a library/helper call that writes through it, a macro " +
        s"invocation, inline assembly, or anything else), given everything in this function?"
      if (!isConstructedCppLocal(loc) && !isScopeQualifierLocal(name, m)) {
        val summary = s"'$name' declared with no initializer, read at line $readLine with a control-flow path from function entry that reaches this read without passing through any write to it"
        emitFindingOracleGated(loc.file.name.headOption.getOrElse("?"), loc.lineNumber.getOrElse(readLine), firstRead, m, summary, recordUninitAmbiguous(readLine, name, m, question))
      }
    }
  }
}

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

FunctionSummaryCpgPass.run(cpg)

def isIndexWriteTarget(c: Call): Boolean = c.astParent match {
  case p: Call if p.name == "<operator>.assignment" => c.argumentIndex == 1
  case f: Call if (f.name == "<operator>.fieldAccess" || f.name == "<operator>.indirectFieldAccess") &&
      f.argument.l.headOption.exists(_.id() == c.id()) =>
    f.astParent match {
      case a: Call if a.name == "<operator>.assignment" => f.argumentIndex == 1
      case _ => false
    }
  case _ => false
}

cpg.call.name("<operator>.indirectIndexAccess")
  .filterNot(isIndexWriteTarget)
  .filterNot(c => hasUnparsedParameterNames(c.method))
  .filterNot(c => isBisonGeneratedParser(c.method))
  .flatMap { c =>
    c.argument.l.headOption.collect { case baseIdent: Identifier => (c, baseIdent) }
  }.l
  .filterNot { case (c, baseIdent) => c.method.parameter.name.toSet.contains(baseIdent.name) }
  .foreach { case (c, baseIdent) =>
    val ownLocOpt = IntraproceduralPointsTo.declOf(baseIdent)
    PointsToResults.singletonPointee(baseIdent) match {
      case Some(pointee)
          if PointsToResults.isArrayLocation(pointee) && !ownLocOpt.contains(pointee) &&
            !PointsToResults.hasGlobalAggregateInit(pointee) =>
        val line = c.lineNumber.getOrElse(Int.MaxValue)
        if (PointsToResults.writesThroughAnyAlias(baseIdent, line).isEmpty) {
          val summary = s"'${baseIdent.name}' aliases an array whose contents were never written before this read (points-to alias analysis)"
          val question = s"'${baseIdent.name}' points to an array that our points-to/alias analysis found no write into anywhere " +
            s"along any alias of it before this read at line $line - but this is an EXISTENTIAL, coarse alias check (it only " +
            s"confirms a SINGLE resolved pointee and looks for writes through any name known to alias it), not a full proof. " +
            s"Given everything visible in this function, is the array genuinely written before this read through some mechanism " +
            s"this alias analysis would miss (e.g. a helper call that writes through a DIFFERENT alias not tracked here, a cast, " +
            s"or initialization at declaration)? If you cannot be sure, answer UNSAFE."
          emitter.emitOracleGated(Medium, List(FlowStep.ofWidened(c, c.method)), Some(summary), Map.empty,
            recordUninitAmbiguous(line, baseIdent.name, c.method, question))
        }
      case _ => ()
    }
  }

def allocNonZeroing(rhs: Expression, depth: Int = 0): Boolean = {
  val unwrapped = rhs match {
    case c: Call if c.name == "<operator>.cast" && c.argument.l.size == 2 => c.argument(2)
    case other => other
  }
  unwrapped match {
    case c: Call if Set("alloca", "_alloca", "ALLOCA", "malloc").contains(c.name) => true
    case c: Call if c.name == "<operator>.new" => c.code.contains("[") && !c.code.trim.matches("(?s).*\\]\\s*\\(\\s*\\).*")
    case c: Call if depth < 3 =>
      c.callee.l.filterNot(_.isExternal).exists { callee =>
        callee.methodReturn.toReturn.astChildren.l.collectFirst { case e: Expression => e }
          .exists(retExpr => allocNonZeroing(retExpr, depth + 1))
      } ||
      FunctionSummaryQueryApi.summaryAtCallSite(c).allocatesNonZeroing
    case _ => false
  }
}

def isWriteThroughBase(i: Identifier): Boolean = {
  def assignTarget(c: Call): Boolean = c.astParent match {
    case a: Call if a.name == "<operator>.assignment" || a.name.startsWith("<operator>.assignment") => c.argumentIndex == 1
    case _ => false
  }
  scala.util.Try(i.astParent).toOption match {
    case Some(c: Call) if c.name == "<operator>.indirectIndexAccess" && c.argument.l.headOption.exists(_.id() == i.id()) =>
      assignTarget(c) || (scala.util.Try(c.astParent).toOption match {
        case Some(f: Call) if (f.name == "<operator>.fieldAccess" || f.name == "<operator>.indirectFieldAccess") => assignTarget(f)
        case _ => false
      })
    case Some(c: Call) if c.name == "<operator>.indirection" => assignTarget(c)
    case Some(c: Call) if c.name == "<operator>.indirectFieldAccess" && c.argument.l.headOption.exists(_.id() == i.id()) => assignTarget(c)
    case Some(c: Call) if c.name == "<operator>.postIncrement" || c.name == "<operator>.preIncrement" ||
      c.name == "<operator>.postDecrement" || c.name == "<operator>.preDecrement" => true
    case _ => false
  }
}

def isDerefRead(i: Identifier): Boolean = scala.util.Try(i.astParent).toOption match {
  case Some(c: Call) if (c.name == "<operator>.indirectIndexAccess" || c.name == "<operator>.indirectFieldAccess") &&
      c.argument.l.headOption.exists(_.id() == i.id()) => !isWriteThroughBase(i)
  case Some(c: Call) if c.name == "<operator>.indirection" => !isWriteThroughBase(i)
  case _ => false
}

cpg.call.name("<operator>.assignment").l.foreach { a =>
  val args = a.argument.l
  if (args.size == 2 && allocNonZeroing(args(1))) {
    args(0) match {
      case target: Identifier if !hasUnparsedParameterNames(a.method) && !builtinTypeWords.contains(target.name) && !declaredTypeNames.contains(target.name) =>
        val m = a.method
        val allocLine = a.lineNumber.getOrElse(Int.MaxValue)
        val uses = m.ast.isIdentifier.nameExact(target.name).l.filter(_.lineNumber.getOrElse(Int.MinValue) > allocLine)
        val writes = uses.filter { u =>
          isWriteThroughBase(u) || isAssignTarget(u) || isAddressOfOperand(u) ||
            (!isDerefRead(u) && u.inCall.l.exists(c => !c.name.startsWith("<operator>")))
        }
        val writeIds = writes.map(_.id()).toSet
        uses.filter(isDerefRead).filterNot(r => isDefinitelyInitialized(r, writeIds)).sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption.foreach { r =>
          val readLine = r.lineNumber.getOrElse(-1)
          val question = s"'${target.name}' was allocated (non-zeroing: alloca/malloc/new[]) at line $allocLine with no recognized " +
            s"write into it before this read at line $readLine - this checker's own structural write-recognition found no " +
            s"indexed-store, dereference-store, address-of, or passing to a non-operator call reaching the buffer on any path " +
            s"from the allocation to this read, but it only recognizes a fixed, explicit set of write mechanisms. Given " +
            s"everything visible in this function, is '${target.name}' actually initialized before this read through some OTHER " +
            s"mechanism (e.g. a library/helper call that writes through it in a way not recognized here, a macro, inline " +
            s"assembly)? If you cannot be sure, answer UNSAFE."
          emitFindingOracleGated(a.file.name.headOption.getOrElse("?"), allocLine, r, m,
            s"'${target.name}' allocated at line $allocLine without initialization, read at line $readLine with a control-flow path from the allocation that reaches it without any write into the buffer",
            recordUninitAmbiguous(readLine, target.name, m, question))
        }
      case _ => ()
    }
  }
}

case class CountedLoop(cs: ControlStructure, v: String, start: Int, endExclusive: Int)
def countedLoopOf(cs: ControlStructure): Option[CountedLoop] = {
  val kids = cs.astChildren.l.sortBy(_.order)
  if (cs.controlStructureType != "FOR" || kids.size < 4) None
  else {
    val initOpt = kids(0).ast.isCall.name("<operator>.assignment").l.headOption.flatMap { a =>
      for {
        n <- a.argument.l.headOption.collect { case i: Identifier => i.name }
        v <- a.argument.l.drop(1).headOption.flatMap(cheapInt)
      } yield (n, v)
    }
    (kids(1), initOpt) match {
      case (c: Call, Some((n, a))) if (c.name == "<operator>.lessThan" || c.name == "<operator>.lessEqualsThan") && c.argument.l.size == 2 &&
          c.argument.l.headOption.exists { case i: Identifier => i.name == n; case _ => false } =>
        c.argument.l.lift(1).flatMap(cheapInt).map(b => CountedLoop(cs, n, a, if (c.name == "<operator>.lessThan") b else b + 1))
      case _ => None
    }
  }
}

def loopIndexedBufferUses(loop: CountedLoop, names: Set[String]): List[(Call, Boolean)] =
  loop.cs.ast.isCall.name("<operator>.indirectIndexAccess").l.flatMap { c =>
    (c.argument.l.headOption, c.argument.l.drop(1).headOption) match {
      case (Some(b: Identifier), Some(ix: Identifier)) if names.contains(b.name) && ix.name == loop.v => Some((c, isIndexWriteTarget(c)))
      case _ => None
    }
  }

lazy val countedLoopsByMethod: Map[Long, List[CountedLoop]] =
  cpg.controlStructure.filter(_.controlStructureType == "FOR").l.filter(cs => Option(cs.method).isDefined).flatMap(countedLoopOf).groupBy(_.cs.method.id())
    .filter(_._2.size >= 2).map { case (k, v) => (k: Long) -> v }

def partialInitFor(m: Method, arr: String, allocLine: Int): Unit = {
  val aliasNames: Set[String] = Set(arr) ++ m.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
    (a.argument.l.headOption, a.argument.l.drop(1).headOption) match {
      case (Some(l: Identifier), Some(r)) if scala.util.Try(aliasRootName2(r)).toOption.flatten.contains(arr) => Some(l.name)
      case _ => None
    }
  }
  val loops = (countedLoopsByMethod.getOrElse(m.id(), Nil)).filter(_.cs.lineNumber.getOrElse(0) > allocLine)
  val withUses = loops.map(l => (l, loopIndexedBufferUses(l, aliasNames)))
  val writeLoops = withUses.filter(_._2.exists(_._2)).map(_._1)
  val readLoops = withUses.filter(x => x._2.nonEmpty && !x._2.exists(_._2)).map(_._1)
  val loopIds = loops.flatMap(_.cs.ast.id.l).toSet
  val allUses = m.ast.isIdentifier.filter(i => aliasNames.contains(i.name)).l.filter(_.lineNumber.getOrElse(0) > allocLine)
  val otherwiseTouched = allUses.exists { u =>
    !loopIds.contains(u.id()) && (isWriteThroughBase(u) || isAddressOfOperand(u) || u.inCall.l.exists(c => !c.name.startsWith("<operator>")))
  }
  if (writeLoops.nonEmpty && readLoops.nonEmpty && !otherwiseTouched) {
    readLoops.sortBy(_.cs.lineNumber.getOrElse(0)).foreach { r =>
      val covered = writeLoops.filter(w => w.cs.lineNumber.getOrElse(0) < r.cs.lineNumber.getOrElse(0) && w.start <= r.start)
      if (covered.nonEmpty && covered.map(_.endExclusive).max < r.endExclusive) {
        loopIndexedBufferUses(r, aliasNames).headOption.foreach { case (readCall, _) =>
          emitFinding(m.file.name.headOption.getOrElse("?"), allocLine, readCall, m,
            s"'$arr' is initialized only for indices below ${covered.map(_.endExclusive).max} but read for indices up to ${r.endExclusive - 1} at line ${readCall.lineNumber.getOrElse(-1)}")
        }
      }
    }
  }
}
def aliasRootName2(e: Expression): Option[String] = e match {
  case i: Identifier => Some(i.name)
  case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.flatMap(aliasRootName2)
  case c: Call if c.name == "<operator>.addressOf" => c.argument.l.headOption.flatMap(aliasRootName2)
  case _ => None
}

if (countedLoopsByMethod.nonEmpty) {
  cpg.local.filterNot(isTypeNameLocal).filter(_.typeFullName.contains("[")).l.foreach { loc =>
    loc.method.headOption.filter(m => countedLoopsByMethod.contains(m.id())).filterNot(hasUnparsedParameterNames)
      .foreach(m => partialInitFor(m, loc.name, loc.lineNumber.getOrElse(0)))
  }
  cpg.call.name("<operator>.assignment").l.foreach { a =>
    val args = a.argument.l
    if (args.size == 2 && Option(a.method).exists(m => countedLoopsByMethod.contains(m.id())) && allocNonZeroing(args(1))) args(0) match {
      case t: Identifier if !hasUnparsedParameterNames(a.method) => partialInitFor(a.method, t.name, a.lineNumber.getOrElse(0))
      case _ => ()
    }
  }
}

val uninitMemberScalarTypes = Set("bool", "_Bool", "char", "signed char", "unsigned char", "short", "unsigned short",
  "int", "unsigned int", "unsigned", "long", "unsigned long", "long long", "unsigned long long", "float", "double",
  "size_t", "ssize_t", "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t")
val uninitMemberFieldOps = Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess")

val typesWithAggregateInit: Set[String] = cpg.call.name("<operator>.assignment").l.flatMap { a =>
  val targetTypeOpt = a.argument.l.headOption.collect {
    case i: Identifier => i.typeFullName.replace("*", "").trim
  }
  val rhsIsAggInit = a.argument.l.drop(1).headOption.exists {
    case c: Call => c.name == "<operator>.arrayInitializer"
    case _ => false
  }
  if (rhsIsAggInit) targetTypeOpt else None
}.toSet

def stripStructKeyword(s: String): String = s.replaceAll("^(struct|union|enum)\\s+", "").trim
def sizeofArgMatchesType(sz: Call, tName: String): Boolean =
  sz.name == "<operator>.sizeOf" && sz.argument.l.headOption.exists {
    case i: Identifier => stripStructKeyword(i.name) == tName
    case ind: Call if ind.name == "<operator>.indirection" =>
      ind.argument.l.headOption.exists {
        case i2: Identifier => i2.typeFullName.replace("*", "").trim == tName
        case _ => false
      }
    case _ => false
  }
def unwrapOneCast(e: Expression): Expression = e match {
  case cast: Call if cast.name == "<operator>.cast" => cast.argument.l.drop(1).headOption.getOrElse(e)
  case _ => e
}
lazy val wholeStructScanCallsByType: Map[String, List[Call]] =
  cpg.call.l.filter(c => !c.name.startsWith("<operator>")).flatMap { c =>
    val args = c.argument.l
    val hasSizeofMatch: String => Boolean = tn => args.exists(a => a.isInstanceOf[Call] && sizeofArgMatchesType(a.asInstanceOf[Call], tn))
    args.collect {
      case rawArg if unwrapOneCast(rawArg).isInstanceOf[Identifier] =>
        val i = unwrapOneCast(rawArg).asInstanceOf[Identifier]
        val tn = i.typeFullName.replace("*", "").trim
        if (hasSizeofMatch(tn)) (tn, c) else (null, null)
      case addrOf: Call if addrOf.name == "<operator>.addressOf" =>
        unwrapOneCast(addrOf.argument.l.headOption.getOrElse(addrOf)) match {
          case i: Identifier if hasSizeofMatch(i.typeFullName.replace("*", "").trim) => (i.typeFullName.replace("*", "").trim, c)
          case _ => (null, null)
        }
    }.filter(_._1 != null).asInstanceOf[List[(String, Call)]]
  }.groupBy(_._1).view.mapValues(_.map(_._2).distinct).toMap

def sizeofTargetTypeName(sz: Call): Option[String] = {
  def innermost(e: Expression): Expression = e match {
    case ind: Call if ind.name == "<operator>.indirection" => ind.argument.l.headOption.map(innermost).getOrElse(e)
    case other => other
  }
  sz.argument.l.headOption.flatMap {
    case i: Identifier => Some(stripStructKeyword(i.name))
    case ind: Call if ind.name == "<operator>.indirection" =>
      innermost(ind) match {
        case i2: Identifier => Some(stripStructKeyword(i2.typeFullName.replace("*", "").trim))
        case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
          Some(stripStructKeyword(fa.typeFullName.replace("*", "").trim))
        case _ => None
      }
    case _ => None
  }
}
def isZeroingAllocName(n: String): Boolean = {
  val l = n.toLowerCase
  l.contains("calloc") || l.contains("zalloc") || l.contains("mallocz") || l.endsWith("malloc0") ||
    l.endsWith("new0") || l.endsWith("alloc0")
}
val typesWithCallocInit: Set[String] = (cpg.call.l.filter(c => isZeroingAllocName(c.name))
  .flatMap(_.argument.l.collect { case sz: Call if sz.name == "<operator>.sizeOf" => sz })
  .flatMap(sizeofTargetTypeName) ++
  cpg.call.name("<operator>.sizeOf").l.filter(_.astParent match {
    case a: Call if a.name == "<operator>.assignment" => a.argument.l.headOption.exists(_.code.trim.matches("(?s).*(^|\\.|->)priv_data_size"))
    case _ => false
  }).flatMap(sizeofTargetTypeName)).toSet

val typesWithMemsetZeroInit: Set[String] = (cpg.call.l.filter(_.name == "memset")
  .filter(_.argument.l.drop(1).headOption.exists { case lit: Literal => lit.code.trim == "0"; case _ => false })
  .flatMap(_.argument.l.drop(2).headOption.collect { case sz: Call if sz.name == "<operator>.sizeOf" => sz })
  .flatMap(sizeofTargetTypeName) ++
  cpg.call.l.filter { c => val l = c.name.toLowerCase; l.endsWith("bzero") || l.endsWith("memzero") }
    .flatMap(_.argument.l.drop(1).headOption.collect { case sz: Call if sz.name == "<operator>.sizeOf" => sz })
    .flatMap(sizeofTargetTypeName)).toSet

val structTypeDeclNames: Set[String] =
  cpg.typeDecl.l.filter(t => !t.isExternal && t.member.nonEmpty).map(t => stripStructKeyword(t.name.trim)).toSet
def structValueTypeName(t: String): String =
  stripStructKeyword(t.replaceAll("\\b(const|volatile)\\b", "").replaceAll("\\s+", " ").trim)
def isInitializerRhs(e: Expression): Boolean = e match {
  case c: Call if c.name == "<operator>.arrayInitializer" => true
  case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.exists(isInitializerRhs)
  case _ => false
}
val typesWithWholeStructAssign: Set[String] = cpg.call.name("<operator>.assignment").l.filter(a => a.argument.l.drop(1).headOption.exists(isInitializerRhs)).flatMap { a =>
  a.argument.l.headOption.flatMap {
    case ind: Call if ind.name == "<operator>.indirection" =>
      ind.argument.l.headOption.collect {
        case i: Identifier => structValueTypeName(i.typeFullName)
        case c: Call => structValueTypeName(c.typeFullName)
      }.filter(_.endsWith("*")).map(_.dropRight(1).trim)
    case i: Identifier => Some(structValueTypeName(i.typeFullName))
    case fa: Call if uninitMemberFieldOps.contains(fa.name) || fa.name == "<operator>.indirectIndexAccess" =>
      Some(structValueTypeName(fa.typeFullName))
    case _ => None
  }.filter(structTypeDeclNames.contains)
}.toSet

val designatedInitMacroShape = """\b[A-Za-z_]\w*\(\s*([A-Za-z_]\w*)\s*,\s*\.[A-Za-z_]\w*\s*=[^=]""".r
val typesWithDesignatedInitMacro: Set[String] = cpg.method.filterNot(_.isExternal).l.flatMap { m =>
  designatedInitMacroShape.findAllMatchIn(m.code).map(_.group(1)).toList.distinct.flatMap { v =>
    (m.local.nameExact(v).typeFullName.l ++ m.parameter.nameExact(v).typeFullName.l)
      .map(structValueTypeName).filter(_.endsWith("*")).map(_.dropRight(1).trim)
  }
}.toSet.intersect(structTypeDeclNames)

val offsetofCallNames = Set("offsetof", "__builtin_offsetof", "<operator>.offsetOf", "G_STRUCT_OFFSET", "FIELD_OFFSET")
val offsetofWrittenMembers: Set[(String, String)] = cpg.call.l.filter(c => offsetofCallNames.contains(c.name)).flatMap { c =>
  c.argument.l match {
    case List(t: Identifier, f: Identifier) => Some((stripStructKeyword(t.name.trim), f.name.trim))
    case List(t, f) => Some((stripStructKeyword(t.code.trim), f.code.replace("<unknown>", "").trim.split("[.\\[]").head))
    case _ => None
  }
}.toSet

val membersByFieldName: Map[String, Set[String]] =
  cpg.member.l.groupBy(_.name).view.mapValues(_.map(_.typeFullName.replace("*", "").trim).toSet).toMap

lazy val typedefAliases457: Map[String, String] =
  cpg.typeDecl.l.flatMap(t => t.aliasTypeFullName.filter(a => a.nonEmpty && a != t.name).map(a => t.name -> a)).toMap
def sameTypeName(declared: String, tName: String): Boolean = {
  def norm(x: String) = stripStructKeyword(x.replace("*", "").replaceAll("\\b(const|volatile)\\b", "").trim)
  val target = norm(tName)
  var cur = norm(declared); var hops = 0
  var hit = cur == target
  while (!hit && hops < 4 && typedefAliases457.contains(cur)) { cur = norm(typedefAliases457(cur)); hops += 1; hit = cur == target }
  hit
}
lazy val fieldAccessCallsByName: Map[String, List[Call]] =
  cpg.call.l.filter(c => uninitMemberFieldOps.contains(c.name)).groupBy(c => c.argument.l.drop(1).headOption.map(_.code).getOrElse(""))
def baseMatchesTypeForWrite(base: Expression, tName: String): Boolean = baseMatchesType(base, tName) || (base match {
  case bi: Identifier => sameTypeName(bi.typeFullName, tName)
  case bc: Call if bc.name == "<operator>.fieldAccess" || bc.name == "<operator>.indirectFieldAccess" => sameTypeName(bc.typeFullName, tName)
  case _ => false
})
def baseMatchesType(base: Expression, tName: String): Boolean = base match {
  case bi: Identifier => bi.typeFullName.replace("*", "").trim == tName
  case bc: Call if bc.name == "<operator>.fieldAccess" || bc.name == "<operator>.indirectFieldAccess" =>
    val resolved = bc.typeFullName.replace("*", "").trim
    resolved == tName || (
      (resolved == "ANY" || resolved.isEmpty) &&
        bc.argument.l.drop(1).headOption.collect { case f: FieldIdentifier => f.canonicalName }
          .exists(innerField => membersByFieldName.getOrElse(innerField, Set.empty).contains(tName))
    )
  case bc: Call => bc.typeFullName.replace("*", "").trim == tName
  case _ => false
}

cpg.typeDecl.l.filter(t => !t.isExternal && t.name.nonEmpty).foreach { t =>
  val tName = t.name.replace("*", "").trim
  if (!typesWithAggregateInit.contains(tName) && !typesWithCallocInit.contains(tName) && !typesWithMemsetZeroInit.contains(tName) &&
      !typesWithWholeStructAssign.contains(stripStructKeyword(tName)) &&
      !typesWithDesignatedInitMacro.contains(stripStructKeyword(tName))) {
  t.member.l.filter { mem =>
    val ty = mem.typeFullName.trim
    (uninitMemberScalarTypes.contains(ty) || ty.endsWith("*")) && !mem.code.contains("=") && !mem.code.contains("{") &&
      !offsetofWrittenMembers.contains((stripStructKeyword(tName), mem.name))
  }.foreach { mem =>
    val fieldName = mem.name
    val accesses = cpg.call.l.filter { c =>
      uninitMemberFieldOps.contains(c.name) && c.argument.l.drop(1).headOption.exists(_.code == fieldName) &&
        c.argument.l.headOption.exists {
          case bi: Identifier => baseMatchesType(bi, tName)
          case bc: Call => baseMatchesType(bc, tName)
          case _ => false
        }
    }
    def isWriteAccess(c: Call): Boolean =
      c.astParent match {
        case a: Call if a.name == "<operator>.assignment" => a.argument.l.headOption.exists(_.id() == c.id())
        case a: Call if a.name == "<operator>.addressOf" => true
        case a: Call if a.name == "<operator>.postIncrement" || a.name == "<operator>.preIncrement" ||
          a.name == "<operator>.postDecrement" || a.name == "<operator>.preDecrement" => true
        case a: Call if Set("<operator>.assignmentPlus", "<operator>.assignmentMinus",
          "<operator>.assignmentMultiplication", "<operator>.assignmentDivision", "<operator>.assignmentModulo",
          "<operator>.assignmentOr", "<operator>.assignmentAnd", "<operator>.assignmentXor",
          "<operator>.assignmentShiftLeft", "<operator>.assignmentShiftRight", "<operator>.assignmentArithmeticShiftRight"
        ).contains(a.name) => a.argument.l.headOption.exists(_.id() == c.id())
        case a: Call if !a.name.startsWith("<operator>.") => true
        case _ => false
      }
    val written = accesses.exists(isWriteAccess) ||
      fieldAccessCallsByName.getOrElse(fieldName, Nil).exists(c =>
        c.argument.l.headOption.exists { case b: Expression => baseMatchesTypeForWrite(b, tName); case _ => false } && isWriteAccess(c))
    val fieldAccessReads = accesses.filterNot(c => c.astParent match {
      case a: Call if a.name == "<operator>.assignment" => a.argument.l.headOption.exists(_.id() == c.id())
      case _ => false
    })
    val reads = fieldAccessReads ++ wholeStructScanCallsByType.getOrElse(tName, Nil)
    if (!written && reads.nonEmpty) {
      val firstRead = reads.minBy(_.lineNumber.getOrElse(Int.MaxValue))
      val summary = s"member '$tName::$fieldName' has no initializer and is never assigned, but is read at line ${firstRead.lineNumber.getOrElse(-1)} in '${firstRead.method.name}'"
      val question = s"'$tName::$fieldName' has no in-class initializer and our whole-program scan found no assignment, " +
        s"address-of, or non-operator-call use of it ANYWHERE in the entire analyzed codebase, yet it is read at line " +
        s"${firstRead.lineNumber.getOrElse(-1)} in '${firstRead.method.name}'. This is a whole-program ABSENCE claim - you are " +
        s"only shown this one function's source, not the whole codebase, so you cannot directly verify the absence claim " +
        s"itself; the question is narrower: does THIS function's own code give any reason to doubt it (e.g. does it write " +
        s"the field through a mechanism this analysis might miss - a cast, a macro, a memcpy/memset over the whole struct, " +
        s"inline assembly)? If you don't see clear evidence of that in this function, answer UNSAFE - do not assume the " +
        s"field is initialized elsewhere just because it seems like it plausibly could be."
      emitFindingOracleGated(firstRead.file.name.headOption.getOrElse("?"), mem.lineNumber.getOrElse(-1), mem, firstRead.method, summary,
        recordUninitAmbiguous(mem.lineNumber.getOrElse(-1), fieldName, firstRead.method, question))

      val siblingWriteSites: List[Call] = cpg.call.name("<operator>.assignment").l.filter { asg =>
        asg.argument.l.headOption.exists {
          case fc: Call if uninitMemberFieldOps.contains(fc.name) =>
            val otherField = fc.argument.l.drop(1).headOption.map(_.code).getOrElse("")
            otherField.nonEmpty && otherField != fieldName && fc.argument.l.headOption.exists {
              case bi: Identifier => bi.typeFullName.replace("*", "").trim == tName
              case bc: Call => bc.typeFullName.replace("*", "").trim == tName
              case _ => false
            }
          case _ => false
        }
      }
      siblingWriteSites.groupBy(_.method).foreach { case (m, sites) =>
        val lastSite = sites.maxBy(_.lineNumber.getOrElse(-1))
        val siteLine = lastSite.lineNumber.getOrElse(-1)
        val summary2 = s"'$tName' member '$fieldName' has no initializer and is never assigned; '${m.name}' writes other fields of a '$tName' instance here but not '$fieldName', and it is read at line ${firstRead.lineNumber.getOrElse(-1)}"
        val question2 = s"'${m.name}' writes other fields of a '$tName' instance here (at line $siteLine) but our whole-program " +
          s"scan found no assignment, address-of, or non-operator-call use of '$tName::$fieldName' anywhere in the entire " +
          s"analyzed codebase - '$fieldName' is read at line ${firstRead.lineNumber.getOrElse(-1)}. Given everything visible " +
          s"in '${m.name}' (and any other field-populating logic it calls), does '$fieldName' get written through a " +
          s"mechanism this analysis might miss (e.g. a memcpy/memset over the whole struct, a helper call, a macro)? If " +
          s"you don't see clear evidence of that, answer UNSAFE."
        emitFindingOracleGated(lastSite.file.name.headOption.getOrElse("?"), siteLine, lastSite, m, summary2,
          recordUninitAmbiguous(siteLine, fieldName, m, question2))
      }
    }
  }
  }
}

val sscanfFamily = Set("sscanf", "vsscanf", "fscanf", "vfscanf")
def countConversionSpecifiers(fmt: String): Int = {
  val noEscaped = fmt.replace("%%", "")
  "%\\d*(\\[[^\\]]*\\]|[a-zA-Z])".r.findAllMatchIn(noEscaped).length
}
def enclosingCondition(call: Call): Option[(ControlStructure, AstNode)] = {
  var current: AstNode = call
  var steps = 0
  var result: Option[(ControlStructure, AstNode)] = None
  while (result.isEmpty && steps < 6) {
    steps += 1
    scala.util.Try(current.astParent).toOption match {
      case Some(cs: ControlStructure) if Set("IF", "WHILE").contains(cs.controlStructureType) =>
        cs.condition.headOption.foreach { cond => if (cond.ast.exists(_.id() == call.id()) || cond.id() == call.id()) result = Some((cs, cond)) }
        if (result.isEmpty) steps = 6
      case Some(_: Method) | None => steps = 6
      case Some(parent) => current = parent
    }
  }
  result
}
def conditionValidatesFullCount(cond: AstNode, call: Call, expected: Int): Boolean = cond match {
  case c: Call if Set("<operator>.equals", "<operator>.greaterEqualsThan", "<operator>.greaterThan").contains(c.name) =>
    val args = c.argument.l
    args.exists(_.id() == call.id()) && args.exists {
      case lit: Literal => lit.code.trim.toIntOption.exists { n =>
        if (c.name == "<operator>.greaterThan") n >= expected - 1 else n >= expected
      }
      case _ => false
    }
  case _ => false
}
sscanfFamily.foreach { fnName =>
  cpg.call.nameExact(fnName).l.foreach { call =>
    val fmtArgOpt = call.argument.l.drop(1).headOption.collect { case lit: Literal => lit.code }
    fmtArgOpt.foreach { fmt =>
      val expectedCount = countConversionSpecifiers(fmt)
      val outputArgs = call.argument.l.drop(2)
      if (expectedCount >= 2 && outputArgs.size >= expectedCount) {
        enclosingCondition(call).foreach { case (cs, cond) =>
          if (!conditionValidatesFullCount(cond, call, expectedCount)) {
            outputArgs.lastOption.foreach {
              case v: Identifier =>
                val callLine = call.lineNumber.getOrElse(Int.MinValue)
                val laterReads = v.method.ast.isIdentifier.nameExact(v.name).l
                  .filter(_.lineNumber.getOrElse(Int.MinValue) > callLine)
                  .filterNot(u => isAssignTarget(u) || isAddressOfOperand(u))
                laterReads.sortBy(_.lineNumber.getOrElse(Int.MaxValue)).headOption.foreach { firstRead =>
                  val readLine = firstRead.lineNumber.getOrElse(Int.MaxValue)
                  val summary = s"'${v.name}' is used at line $readLine after ${fnName}() at line $callLine, whose return value is only checked for " +
                    s"truthy/non-zero - the format string expects $expectedCount conversions, so '${v.name}' (the last output argument) may not have " +
                    s"been written if fewer succeeded"
                  val question = s"'${v.name}' is the last output argument of ${fnName}(\"$fmt\", ...) at line $callLine, which expects $expectedCount " +
                    s"successful conversions to fully populate every output argument - the guard controlling this code only checks the return value " +
                    s"for truthy/non-zero, not compared against $expectedCount. '${v.name}' is then used at line $readLine. Given everything in this " +
                    s"function, is it provably safe to assume '${v.name}' was actually written here (e.g. the input is guaranteed to always match the " +
                    s"full format)? If you cannot be sure, answer UNSAFE."
                  emitFindingOracleGated(v.file.name.headOption.getOrElse("?"), readLine, firstRead, v.method, summary,
                    recordUninitAmbiguous(readLine, v.name, v.method, question))
                }
              case _ => ()
            }
          }
        }
      }
    }
  }
}

def unwrapCastForStrlen(e: Expression): Expression = e match {
  case cast: Call if cast.name == "<operator>.cast" => cast.argument.l.drop(1).headOption.getOrElse(e)
  case _ => e
}
def isStrlenOf(e: Expression, baseName: String): Boolean = unwrapCastForStrlen(e) match {
  case c: Call if c.name == "strlen" || c.name == "STRLEN" =>
    c.argument.l.headOption.map(unwrapCastForStrlen).exists { case i: Identifier => i.name == baseName; case _ => false }
  case _ => false
}
def hasNonEmptyGuard(m: Method, baseName: String, beforeLine: Int): Boolean = {
  val eqOps = Set("<operator>.equals", "<operator>.notEquals")
  m.ast.isCall.l.exists { g =>
    val gLine = g.lineNumber.getOrElse(Int.MaxValue)
    gLine <= beforeLine && (
      ((g.name == "strlen" || g.name == "STRLEN") && g.argument.l.headOption.map(unwrapCastForStrlen).exists { case i: Identifier => i.name == baseName; case _ => false }) ||
      (eqOps.contains(g.name) && g.argument.l.exists {
        case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
          iac.argument.l.headOption.exists { case i: Identifier => i.name == baseName; case _ => false }
        case _ => false
      })
    )
  }
}
cpg.call.name("<operator>.assignment").l.foreach { a =>
  a.argument.l.headOption.collect { case i: Identifier => i }.foreach { ptrVar =>
    a.argument.l.drop(1).headOption.map(unwrapCastForStrlen).collect {
      case add: Call if add.name == "<operator>.addition" && add.argument.l.size == 2 => add
    }.foreach { add =>
      add.argument.l.headOption.collect { case bi: Identifier => bi }.foreach { baseIdent =>
        if (isStrlenOf(add.argument(2), baseIdent.name)) {
          val assignLine = a.lineNumber.getOrElse(Int.MaxValue)
          val m = a.method
          val decOps = Set("<operator>.preDecrement", "<operator>.postDecrement", "<operator>.assignmentMinus")
          val decrements = m.ast.isCall.filter(c => decOps.contains(c.name) &&
            c.argument.l.headOption.exists { case i: Identifier => i.name == ptrVar.name; case _ => false }).l
            .filter(_.lineNumber.getOrElse(Int.MinValue) > assignLine).sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          decrements.headOption.foreach { dec =>
            val decLine = dec.lineNumber.getOrElse(Int.MaxValue)
            if (!hasNonEmptyGuard(m, baseIdent.name, decLine)) {
              val derefs = m.ast.isCall.filter(c => Set("<operator>.indirection", "<operator>.indirectIndexAccess").contains(c.name) &&
                c.argument.l.headOption.exists { case i: Identifier => i.name == ptrVar.name; case _ => false }).l
                .filter(_.lineNumber.getOrElse(Int.MinValue) >= decLine).sortBy(_.lineNumber.getOrElse(Int.MaxValue))
              derefs.headOption.foreach { deref =>
                val derefLine = deref.lineNumber.getOrElse(Int.MaxValue)
                val summary = s"'${ptrVar.name}' is set to '${baseIdent.name} + strlen(${baseIdent.name})' at line $assignLine then decremented at line " +
                  s"$decLine and dereferenced at line $derefLine - no check that '${baseIdent.name}' is non-empty (strlen > 0) before the decrement, so " +
                  s"'${ptrVar.name}' could point before '${baseIdent.name}''s start"
                val question = s"'${ptrVar.name}' = '${baseIdent.name} + strlen(${baseIdent.name})' then decremented and dereferenced at line $derefLine - " +
                  s"if '${baseIdent.name}' is empty, '${ptrVar.name}' would point before its own buffer start. Given everything in this function, is " +
                  s"'${baseIdent.name}' provably non-empty at this point? If you cannot be sure, answer UNSAFE."
                emitFindingOracleGated(deref.file.name.headOption.getOrElse("?"), derefLine, deref, m, summary,
                  recordUninitAmbiguous(derefLine, ptrVar.name, m, question))
              }
            }
          }
          if (decrements.isEmpty) {
            val afterAssign = m.ast.isIdentifier.nameExact(ptrVar.name).l.filter(_.lineNumber.getOrElse(Int.MinValue) > assignLine)
            val passedToCalls = afterAssign.flatMap(_.inCall.l).filter(c => c.name != "<operator>.assignment" && !c.name.startsWith("<operator>")).l
            passedToCalls.foreach { call =>
              val ourIds = afterAssign.map(_.id()).toSet
              call.argument.l.find(a => ourIds.contains(a.id())).map(_.argumentIndex).foreach { argIdx =>
                call.callee.l.foreach { callee =>
                  callee.parameter.index(argIdx).headOption.foreach { param =>
                    val riskyDerefs = callee.ast.isCall.filter(_.name == "<operator>.indirection").l.filter { ind =>
                      ind.argument.l.headOption.exists {
                        case sub: Call if sub.name == "<operator>.subtraction" =>
                          sub.argument.l.headOption.exists { case i: Identifier => i.name == param.name; case _ => false } &&
                            sub.argument.l.drop(1).headOption.exists(_.isInstanceOf[Literal])
                        case _ => false
                      }
                    }
                    val guardOpsForParam = Set("<operator>.equals", "<operator>.notEquals", "<operator>.greaterThan",
                      "<operator>.greaterEqualsThan", "<operator>.lessThan", "<operator>.lessEqualsThan", "<operator>.logicalNot")
                    val calleeHasOwnGuard = callee.ast.isCall.filter(c => guardOpsForParam.contains(c.name)).l
                      .exists(_.argument.l.exists { case i: Identifier => i.name == param.name; case _ => false })
                    if (riskyDerefs.nonEmpty && !calleeHasOwnGuard) {
                      val callLine = call.lineNumber.getOrElse(Int.MaxValue)
                      val deref = riskyDerefs.minBy(_.lineNumber.getOrElse(Int.MaxValue))
                      val summary = s"'${ptrVar.name}' is set to '${baseIdent.name} + strlen(${baseIdent.name})' at line $assignLine then passed to " +
                        s"${callee.name}() at line $callLine, which dereferences that parameter one element back ('${param.name} - 1') with no guard of " +
                        s"its own - no check that '${baseIdent.name}' is non-empty (strlen > 0) before the call, so the passed pointer could point before " +
                        s"'${baseIdent.name}''s start"
                      val question = s"'${ptrVar.name}' = '${baseIdent.name} + strlen(${baseIdent.name})' is passed to ${callee.name}() at line $callLine, " +
                        s"which (per its own body) dereferences one element before its corresponding parameter with no guard of its own - if " +
                        s"'${baseIdent.name}' is empty, this would read before '${baseIdent.name}''s buffer start. Given everything shown (both functions), " +
                        s"is '${baseIdent.name}' provably non-empty at this call? If you cannot be sure, answer UNSAFE."
                      emitFindingOracleGated(call.file.name.headOption.getOrElse("?"), callLine, call, m, summary,
                        recordUninitAmbiguous(callLine, ptrVar.name, m, question))
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}

emitter.close()
LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
