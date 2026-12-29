// CWE-476: NULL pointer dereference.
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, ControlStructure, Expression, Identifier, Literal, Method, MethodParameterIn}

FunctionSummaryCpgPass.run(cpg)
IntraproceduralNullability.extraNoReturnCheck = (callee: Method) => FunctionSummaryQueryApi.summaryFor(callee).isNoReturn

new NullabilityCpgPass(cpg).createAndApply()

import CheckerCommon._
import CheckerDSL._

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def recordNullAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "null_deref_safety", question)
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

val guardOps = Set("<operator>.equals", "<operator>.notEquals", "<operator>.logicalNot")

def hasNullCheck(m: Method, identName: String, afterLine: Int, beforeLine: Int): Boolean =
  m.ast.isCall.name(guardOps.toSeq: _*).l.exists { g =>
    val gLine = g.lineNumber.getOrElse(Int.MinValue)
    gLine > afterLine && gLine <= beforeLine &&
      g.argument.l.exists(a => a.ast.isIdentifier.name.l.contains(identName))
  }

def isInsideSizeof(c: Call): Boolean = {
  var current: io.shiftleft.codepropertygraph.generated.nodes.AstNode = c
  var steps = 0
  var found = false
  while (steps < 10 && !found) {
    steps += 1
    current.astParent match {
      case sz: Call if sz.name == "<operator>.sizeOf" => found = true
      case next: Call => current = next
      case _ => steps = 10
    }
  }
  found
}

def derefUses(m: Method, identName: String): List[Call] = {
  val indirection = m.ast.isCall.name("<operator>.indirection").filter(c => c.argument(1) match { case i: Identifier => i.name == identName; case _ => false })
  val fieldAccess = m.ast.isCall.name("<operator>.indirectFieldAccess").filter(c => c.argument(1) match { case i: Identifier => i.name == identName; case _ => false })
  val indexAccess = m.ast.isCall.name("<operator>.indirectIndexAccess").filter(c => c.argument(1) match { case i: Identifier => i.name == identName; case _ => false })
  (indirection.l ++ fieldAccess.l ++ indexAccess.l).filterNot(isInsideSizeof)
}

case class NullableOrigin(varName: String, line: Int, method: Method, file: String, desc: String, isCrossFn: Boolean = false, node: Option[CfgNode] = None)

lazy val allocOrigins: List[NullableOrigin] = cpg.call.name("malloc", "calloc", "realloc").l.flatMap { alloc =>
  alloc.inAssignment.target.isIdentifier.name.l.headOption.map { varName =>
    NullableOrigin(varName, alloc.lineNumber.getOrElse(Int.MinValue), alloc.method, alloc.file.name.headOption.getOrElse("?"), s"allocated via ${alloc.name}()")
  }
}

lazy val nullAssignOrigins: List[NullableOrigin] = cpg.call.name("<operator>.assignment").l.flatMap { a =>
  val targetOpt = a.argument.l.headOption.collect { case i: Identifier => i.name }
  val rhsIsNull = a.argument.l.drop(1).headOption.exists {
    case i: Identifier => i.name == "NULL"
    case _ => false
  }
  if (rhsIsNull) targetOpt.map { varName =>
    NullableOrigin(varName, a.lineNumber.getOrElse(Int.MinValue), a.method, a.file.name.headOption.getOrElse("?"), "assigned the literal NULL", node = Some(a))
  } else None
}

lazy val crossFnOrigins: List[NullableOrigin] = (allocOrigins ++ nullAssignOrigins).flatMap { origin =>
  val m = origin.method
  val sameVarUses = m.ast.isIdentifier.name(origin.varName).l.filter(_.lineNumber.getOrElse(Int.MinValue) > origin.line)
  val passedToCalls = sameVarUses.flatMap(_.inCall.l).filter(c => c.name != "<operator>.assignment" && !c.name.startsWith("<operator>")).l
  passedToCalls.flatMap { call =>
    if (NullabilityResults.nullabilityBefore(call, origin.varName) == NotNull) Nil
    else {
    val args = call.argument.l
    val ourIds = sameVarUses.map(_.id()).toSet
    val argIndexOpt = args.find(a => ourIds.contains(a.id())).map(_.argumentIndex)
    argIndexOpt.toList.flatMap { idx =>
      (call.callee.l ++ resolvedVirtualCallee(call)).flatMap { callee =>
        callee.parameter.index(idx).headOption.map { p =>
          NullableOrigin(p.name, Int.MinValue, callee, callee.file.name.headOption.getOrElse("?"),
            s"received via ${call.name}() a value that was ${origin.desc} at ${origin.file}:${origin.line} (in ${origin.method.name}())", isCrossFn = true)
        }
      }
    }
    }
  }
}

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()
lazy val nullableOriginNamesByMethod: Map[Method, Set[String]] =
  (allocOrigins ++ nullAssignOrigins).groupBy(_.method).view.mapValues(_.map(_.varName).toSet).toMap
val isCallerArgNullableOrigin: Expression => Boolean = {
  case i: Identifier => nullableOriginNamesByMethod.get(i.method).exists(_.contains(i.name))
  case _ => false
}
lazy val methodsWithDerefs: List[Method] =
  cpg.call.name("<operator>.indirection", "<operator>.indirectFieldAccess", "<operator>.indirectIndexAccess").l
    .map(_.method).distinct.l
lazy val addressOfRelayOrigins: List[NullableOrigin] = methodsWithDerefs.flatMap { callee =>
  PointsToTaintRelay.relayedTaintFromCallerAddressOf(callee)(isCallerArgNullableOrigin).collect {
    case i: Identifier =>
      NullableOrigin(i.name, Int.MinValue, callee, callee.file.name.headOption.getOrElse("?"),
        "received via a pointer-to-pointer parameter a value that may be NULL in the caller", isCrossFn = true)
  }
}

def isGlobalRef(i: Identifier): Boolean = i.code.startsWith("<global> ")

lazy val nullableGlobalWrites: List[(String, String)] = cpg.call.name("<operator>.assignment").l.flatMap { a =>
  a.argument.l.headOption.collect { case i: Identifier if isGlobalRef(i) => i }.flatMap { globalIdent =>
    val rhs = a.argument.l.drop(1).headOption
    val isNullableRhs = rhs.exists {
      case i: Identifier if i.name == "NULL" => true
      case i: Identifier =>
        (allocOrigins ++ nullAssignOrigins).exists(o => o.method == a.method && o.varName == i.name && o.line <= a.lineNumber.getOrElse(Int.MaxValue))
      case _ => false
    }
    if (isNullableRhs) Some((globalIdent.name, globalIdent.typeFullName)) else None
  }
}
lazy val nullableGlobalNamesAndTypes: Set[(String, String)] = nullableGlobalWrites.toSet

lazy val globalReadRelayOrigins: List[NullableOrigin] = cpg.call.name("<operator>.assignment").l.flatMap { a =>
  val rhsGlobalOpt = a.argument.l.drop(1).headOption.collect {
    case i: Identifier if isGlobalRef(i) && nullableGlobalNamesAndTypes.contains((i.name, i.typeFullName)) => i.name
  }
  rhsGlobalOpt.flatMap { globalName =>
    a.argument.l.headOption.collect { case i: Identifier => i.name }.map { localVarName =>
      NullableOrigin(localVarName, a.lineNumber.getOrElse(Int.MinValue), a.method, a.file.name.headOption.getOrElse("?"),
        s"received via global variable '$globalName' a value that may be NULL, set in a different function", isCrossFn = true)
    }
  }
}

val nullableOrigins = allocOrigins ++ nullAssignOrigins ++ crossFnOrigins ++ addressOfRelayOrigins ++ globalReadRelayOrigins

def flattenOrDisjuncts(e: AstNode): List[Call] = e match {
  case or: Call if or.name == "<operator>.logicalOr" => or.argument.l.flatMap(flattenOrDisjuncts)
  case c: Call => List(c)
  case _ => Nil
}
def isNullOperand(e: Expression): Boolean = e match {
  case i: Identifier => i.name == "NULL"
  case lit: Literal   => lit.code.trim == "0" || lit.code.trim == "NULL"
  case _ => false
}
def isNullEqualityOn(c: Call, identName: String): Boolean = c.name == "<operator>.equals" && {
  val args = c.argument.l
  args.size == 2 && (
    (args(0).isInstanceOf[Identifier] && args(0).asInstanceOf[Identifier].name == identName && isNullOperand(args(1))) ||
    (args(1).isInstanceOf[Identifier] && args(1).asInstanceOf[Identifier].name == identName && isNullOperand(args(0)))
  )
}
def isOrChainNullGuarded(startNode: AstNode, identName: String): Boolean = {
  var found = false
  var current: AstNode = startNode
  var steps = 0
  var keepGoing = true
  while (keepGoing && !found && steps < 20) {
    steps += 1
    current.astParent match {
      case or: Call if or.name == "<operator>.logicalOr" =>
        val args = or.argument.l
        val myIdx = args.indexWhere(_.id() == current.id())
        if (myIdx > 0)
          found = args.take(myIdx).flatMap(flattenOrDisjuncts).exists(d => isNullEqualityOn(d, identName) || isNegatedIdent(d, identName))
        current = or
      case other: AstNode if other.isInstanceOf[Call] || other.isInstanceOf[Expression] => current = other
      case _ => keepGoing = false
    }
  }
  found
}

def isNonNullEqualityOn(e: Expression, identName: String): Boolean = e match {
  case c: Call if c.name == "<operator>.notEquals" =>
    val args = c.argument.l
    args.size == 2 && (
      (args(0).isInstanceOf[Identifier] && args(0).asInstanceOf[Identifier].name == identName && isNullOperand(args(1))) ||
      (args(1).isInstanceOf[Identifier] && args(1).asInstanceOf[Identifier].name == identName && isNullOperand(args(0)))
    )
  case _ => false
}
def isBareTruthyIdent(e: Expression, identName: String): Boolean = e match {
  case i: Identifier => i.name == identName
  case _ => false
}
def flattenAndConjuncts(e: Expression): List[Expression] = e match {
  case and: Call if and.name == "<operator>.logicalAnd" => and.argument.l.flatMap(flattenAndConjuncts)
  case other => List(other)
}
def isAndChainNullGuarded(startNode: AstNode, identName: String): Boolean = {
  var found = false
  var current: AstNode = startNode
  var steps = 0
  var keepGoing = true
  while (keepGoing && !found && steps < 20) {
    steps += 1
    current.astParent match {
      case and: Call if and.name == "<operator>.logicalAnd" =>
        val args = and.argument.l
        val myIdx = args.indexWhere(_.id() == current.id())
        if (myIdx > 0)
          found = args.take(myIdx).flatMap(flattenAndConjuncts).exists { a =>
            isNonNullEqualityOn(a, identName) || isBareTruthyIdent(a, identName)
          }
        current = and
      case other: AstNode if other.isInstanceOf[Call] || other.isInstanceOf[Expression] => current = other
      case _ => keepGoing = false
    }
  }
  found
}
def isTernaryNullGuarded(startNode: AstNode, identName: String): Boolean = {
  var found = false
  var current: AstNode = startNode
  var steps = 0
  var keepGoing = true
  while (keepGoing && !found && steps < 20) {
    steps += 1
    current.astParent match {
      case c: Call if c.name == "<operator>.conditional" && c.argument.l.size == 3 =>
        val cond = c.argument(1).asInstanceOf[Expression]
        val trueB = c.argument(2)
        val falseB = c.argument(3)
        val inTrue = trueB.id() == current.id()
        val inFalse = falseB.id() == current.id()
        val isNullCond = cond match { case cc: Call => isNullEqualityOn(cc, identName); case _ => false }
        if (inTrue && (isNonNullEqualityOn(cond, identName) || isBareTruthyIdent(cond, identName))) found = true
        else if (inFalse && (isNullCond || isNegatedIdent(cond, identName))) found = true
        current = c
      case other: AstNode if other.isInstanceOf[Call] || other.isInstanceOf[Expression] => current = other
      case _ => keepGoing = false
    }
  }
  found
}

def isNegatedIdent(e: Expression, identName: String): Boolean = e match {
  case c: Call if c.name == "<operator>.logicalNot" =>
    c.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false }
  case _ => false
}
def isKnownTerminatingCallName(n: String): Boolean = n.toLowerCase.contains("throw")
def isTerminatingMacroGuarded(deref: CfgNode, identName: String): Boolean = {
  val derefLine = deref.lineNumber.getOrElse(Int.MaxValue)
  deref.method.ast.isControlStructure.filter(_.controlStructureType == "IF").l.exists { ifCs =>
    ifCs.lineNumber.getOrElse(Int.MaxValue) < derefLine &&
      ifCs.condition.l.exists {
        case c: Call if isNullEqualityOn(c, identName) => true
        case e: Expression => isNegatedIdent(e, identName)
        case _ => false
      } &&
      (ifCs.whenTrue.ast.isReturn.nonEmpty || ifCs.whenTrue.ast.isCall.name.l.exists(isKnownTerminatingCallName))
  }
}

def freshNonCopyValue(e: Expression): Boolean = e match {
  case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.exists(freshNonCopyValue)
  case c: Call if c.name == "<operator>.new" || c.name == "<operator>.addressOf" => true
  case c: Call => !c.name.startsWith("<operator>")
  case l: Literal => l.code.trim.startsWith("\"")
  case _ => false
}
def nullMayReach(identName: String, from: CfgNode, to: CfgNode): Boolean = {
  def isTarget(e: Expression) = e match { case t: Identifier => t.name == identName; case _ => false }
  def isKill(n: CfgNode): Boolean =
    n.ast.isCall.filter(_.name == "<operator>.assignment").exists(a => a.argument.l.headOption.exists(isTarget) &&
      a.argument.l.drop(1).headOption.exists(rhs => freshNonCopyValue(rhs))) ||
      n.ast.isCall.exists(c => c.argument.l.exists {
        case addr: Call if addr.name == "<operator>.addressOf" => addr.argument.l.headOption.exists(isTarget)
        case _ => false
      })
  val seen = scala.collection.mutable.Set[Long](from.id())
  var frontier: List[CfgNode] = from.cfgNext.l.filter(n => seen.add(n.id()))
  var steps = 0
  var reached = frontier.exists(_.id() == to.id())
  while (!reached && frontier.nonEmpty && steps < 20000) {
    frontier = frontier.filterNot(isKill)
    val next = frontier.flatMap(_.cfgNext.l).filter(n => seen.add(n.id()))
    steps += next.size
    reached = next.exists(_.id() == to.id())
    frontier = next
  }
  reached || frontier.nonEmpty
}

nullableOrigins.foreach { origin =>
  val m = origin.method
  val uses = derefUses(m, origin.varName).filter(_.lineNumber.getOrElse(Int.MinValue) > origin.line).sortBy(_.lineNumber.getOrElse(Int.MaxValue))
  uses.headOption.foreach { firstDeref =>
    val derefLine = firstDeref.lineNumber.getOrElse(Int.MaxValue)
    val suppressed =
      if (origin.isCrossFn) hasNullCheck(m, origin.varName, Int.MinValue, derefLine)
      else NullabilityResults.nullabilityBefore(firstDeref, origin.varName) == NotNull ||
        isOrChainNullGuarded(firstDeref, origin.varName) ||
        isAndChainNullGuarded(firstDeref, origin.varName) ||
        isTernaryNullGuarded(firstDeref, origin.varName) ||
        isTerminatingMacroGuarded(firstDeref, origin.varName) ||
        origin.node.exists(n => !nullMayReach(origin.varName, n, firstDeref))
    if (!suppressed) {
      val originLineStr = if (origin.isCrossFn) "function entry" else s"line ${origin.line}"
      val sourceLine = if (origin.isCrossFn) derefLine else origin.line
      val summary = s"pointer ${origin.desc} at $originLineStr, dereferenced at line $derefLine with no NULL-check found in between"
      val question = s"Pointer `${origin.varName}` ${origin.desc} at $originLineStr, dereferenced at line " +
        s"$derefLine - this checker's own forward nullability analysis found no NULL-check between the origin " +
        s"and this dereference - is this specific dereference provably safe from a NULL pointer here, given " +
        s"everything in this function? IMPORTANT: a value returned by malloc/calloc/realloc/new (or any other " +
        s"allocator) CAN be NULL on allocation failure - do NOT treat a pointer as safe just because it was " +
        s"'just assigned' from an allocator call; only an EXPLICIT check of that specific allocation's own " +
        s"return value, occurring BEFORE this dereference (not after - a check appearing later in the function, " +
        s"after this dereference has already executed, protects nothing here), counts as evidence of safety."
      emitFindingOracleGated(origin.file, sourceLine, firstDeref, m, summary, recordNullAmbiguous(derefLine, origin.varName, m, question))
    }
  }
}

val nullableApiNames: Set[String] = Set(
  "X509V3_EXT_d2i", "OPENSSL_strdup", "OPENSSL_memdup", "OPENSSL_clone",
  "OPENSSL_malloc", "OPENSSL_zalloc", "OPENSSL_realloc", "CRYPTO_malloc", "CRYPTO_zalloc", "CRYPTO_realloc", "CRYPTO_strdup",
  "av_malloc", "av_mallocz", "av_realloc", "av_calloc", "av_strdup", "av_memdup", "av_mallocz_array", "av_malloc_array")
def isNullableApiName(n: String): Boolean =
  nullableApiNames.contains(n) || n.endsWith("_dup")
def isNullTolerantCallee(n: String): Boolean =
  n == "free" || n.endsWith("_free") || n.endsWith("_free_all") || n.endsWith("_clear_free") || n.endsWith("_unref") ||
    n == "av_freep" || n == "OPENSSL_cleanse" || n == "OPENSSL_clear_free" || n.endsWith("printf") || n == "ERR_raise" ||
    n == "ERR_raise_data" || n == "av_log" || n == "assert" || n == "ossl_assert" || n == "OPENSSL_assert" || n.startsWith("<operator>")

case class ApiOrigin(code: String, line: Int, method: Method, file: String, api: String)
lazy val apiOrigins: List[ApiOrigin] = cpg.call.filter(c => isNullableApiName(c.name)).l.flatMap { call =>
  val assignOpt: Option[Call] = call.astParent match {
    case a: Call if a.name == "<operator>.assignment" => Some(a)
    case cast: Call if cast.name == "<operator>.cast" =>
      cast.astParent match { case a: Call if a.name == "<operator>.assignment" => Some(a); case _ => None }
    case _ => None
  }
  assignOpt.flatMap { a =>
    val args = a.argument.l
    if (args.size == 2 && args(1).code.trim != "") {
      val targetOk = args(0) match {
        case _: Identifier => true
        case t: Call => t.name == "<operator>.indirectFieldAccess" || t.name == "<operator>.fieldAccess"
        case _ => false
      }
      if (targetOk && (a.argument(2) == call || a.argument(2).ast.isCall.exists(_.id() == call.id())))
        Some(ApiOrigin(args(0).code.trim, a.lineNumber.getOrElse(Int.MinValue), a.method, a.file.name.headOption.getOrElse("?"), call.name))
      else None
    } else None
  }
}

def apiUses(o: ApiOrigin): List[(Call, Int)] = {
  val m = o.method
  val derefs = m.ast.isCall.filter(c =>
    (c.name == "<operator>.indirection" || c.name == "<operator>.indirectFieldAccess" || c.name == "<operator>.indirectIndexAccess") &&
      c.argument.l.headOption.exists(_.code.trim == o.code)).l.filterNot(isInsideSizeof)
  val argUses = m.ast.isCall.filter(c => !isNullTolerantCallee(c.name) &&
    c.argument.l.exists(a => a.code.trim == o.code && a.argumentIndex > 0)).l
  val receiverUses = m.ast.isCall.filter(c => !isNullTolerantCallee(c.name) &&
    c.argument.l.exists(a => a.code.trim == o.code && a.argumentIndex == 0)).l
  (derefs ++ argUses ++ receiverUses).map(c => (c, c.lineNumber.getOrElse(Int.MaxValue))).filter(_._2 > o.line).sortBy(_._2)
}

def containsNode(root: AstNode, target: AstNode): Boolean = root.id() == target.id() || root.ast.exists(_.id() == target.id())

def apiOriginGuardedBefore(o: ApiOrigin, use: Call): Boolean = {
  val m = o.method
  val useLine = use.lineNumber.getOrElse(Int.MaxValue)
  def mentionsTarget(e: AstNode): Boolean = e match {
    case a: Call if a.name == "<operator>.assignment" =>
      a.argument.l.headOption.exists(_.code.trim == o.code) || a.argument.l.drop(1).headOption.exists(mentionsTarget)
    case other => other.code.trim == o.code
  }
  val guardCalls = m.ast.isCall.filter(c => guardOps.contains(c.name)).l.exists { g =>
    val ln = g.lineNumber.getOrElse(Int.MinValue)
    ln >= o.line && ln <= useLine && !containsNode(g, use) && g.argument.l.exists(mentionsTarget)
  }
  lazy val guardConditions = m.ast.isControlStructure.l.exists { cs =>
    val ln = cs.lineNumber.getOrElse(Int.MinValue)
    ln >= o.line && ln <= useLine && cs.condition.l.exists { c =>
      (!containsNode(c, use) && (c.code.trim == o.code ||
        (c match {
          case lc: Call if lc.name == "<operator>.logicalAnd" || lc.name == "<operator>.logicalOr" => lc.argument.l.exists(_.code.trim == o.code)
          case _ => false
        }))) ||
      (c match {
        case lc: Call if lc.name == "<operator>.logicalAnd" =>
          val args = lc.argument.l
          val useOperandIdx = args.filter(a => containsNode(a, use)).map(_.argumentIndex).minOption
          useOperandIdx.exists(idx => args.exists(a => a.argumentIndex < idx && a.code.trim == o.code))
        case _ => false
      })
    }
  }
  val reassigned = m.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { a =>
    val ln = a.lineNumber.getOrElse(Int.MinValue)
    ln > o.line && ln < useLine && a.argument.l.headOption.exists(_.code.trim == o.code)
  }
  def mentionsNullCheck(e: AstNode): Boolean = e match {
    case c: Call if c.name == "<operator>.logicalAnd" || c.name == "<operator>.logicalOr" =>
      c.argument.l.exists(mentionsNullCheck)
    case c: Call if c.name == "<operator>.notEquals" =>
      val args = c.argument.l
      args.size == 2 &&
        ((args(0).code.trim == o.code && isNullOperand(args(1))) || (args(1).code.trim == o.code && isNullOperand(args(0))))
    case c: Call if c.name == "<operator>.assignment" =>
      c.argument.l.headOption.exists(_.code.trim == o.code)
    case i: Identifier => i.code.trim == o.code
    case _ => false
  }
  lazy val loopGuarded = m.ast.isControlStructure.l.exists { cs =>
    Set("WHILE", "FOR", "DO").contains(cs.controlStructureType) &&
      (cs.whenTrue.ast.id.toSet.contains(use.id()) || cs.astChildren.isBlock.ast.id.toSet.contains(use.id())) &&
      cs.condition.l.exists(mentionsNullCheck)
  }
  lazy val sameExprGuarded = isAndChainNullGuarded(use, o.code) || isOrChainNullGuarded(use, o.code) || isTernaryNullGuarded(use, o.code)
  guardCalls || guardConditions || reassigned || loopGuarded || sameExprGuarded
}

val FATAL_ASSERT_NAMES = Set("zmq_assert", "ZMQ_ASSERT")
def isLiteralFalsy(e: Expression): Boolean = e match {
  case lit: Literal => lit.code.trim == "false" || lit.code.trim == "0"
  case i: Identifier => i.name == "false"
  case _ => false
}
def precededByFatalAssert(r: AstNode): Boolean = {
  val siblings = r.astParent.astChildren.l.sortBy(_.order)
  val idx = siblings.indexWhere(_.id() == r.id())
  idx > 0 && (siblings(idx - 1) match {
    case c: Call if FATAL_ASSERT_NAMES.contains(c.name) => c.argument.l.headOption.exists(isLiteralFalsy)
    case _ => false
  })
}

def nullTestIn(e: Expression, name: String): Boolean = e match {
  case c: Call if isNullEqualityOn(c, name) => true
  case c: Call if c.name == "<operator>.logicalAnd" => c.argument.l.exists(a => nullTestIn(a, name))
  case other => isNegatedIdent(other, name)
}
def handlesOwnNullResult(m: Method, name: String): Boolean =
  m.ast.isControlStructure.filter(_.controlStructureType == "IF").l.exists { ifCs =>
    ifCs.condition.l.exists {
      case e: Expression => nullTestIn(e, name)
      case _ => false
    } && ifCs.whenTrue.ast.isReturn.isEmpty &&
      ifCs.whenTrue.ast.isCall.l.exists(c => !c.name.startsWith("<operator>") || c.name == "<operator>.pointerCall")
  } || m.ast.isCall.l.exists(c => c.name.toLowerCase.contains("assert") &&
    c.argument.l.exists { case i: Identifier => i.name == name; case _ => false })

val libcAllocatorNames = Set("malloc", "calloc", "realloc", "strdup", "strndup", "aligned_alloc", "reallocarray")
def unwrapCastsR15(e: Expression): Expression = e match {
  case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.map(unwrapCastsR15).getOrElse(e)
  case other => other
}
def isZeroTestOfIntParam(e: Expression, m: Method): Boolean = {
  def intParam(x: Expression): Boolean = unwrapCastsR15(x) match {
    case i: Identifier => m.parameter.nameExact(i.name).l.exists(p => !p.typeFullName.contains("*") && !p.typeFullName.contains("["))
    case _ => false
  }
  def zeroLit(x: Expression): Boolean = x match {
    case l: Literal => l.code.trim.replaceAll("[uUlL]+$", "") == "0"
    case _ => false
  }
  e match {
    case c: Call if c.name == "<operator>.logicalOr" => c.argument.l.nonEmpty && c.argument.l.forall(a => isZeroTestOfIntParam(a, m))
    case c: Call if c.name == "<operator>.equals" && c.argument.l.size == 2 =>
      (intParam(c.argument.l(0)) && zeroLit(c.argument.l(1))) || (zeroLit(c.argument.l(0)) && intParam(c.argument.l(1)))
    case c: Call if c.name == "<operator>.logicalNot" => c.argument.l.headOption.exists(intParam)
    case _ => false
  }
}
def isZeroSizeOnlyNullReturn(m: Method, r: Return): Boolean =
  r.inAstMinusLeaf.isControlStructure.filter(_.controlStructureType == "IF").l.headOption.exists { ifCs =>
    ifCs.whenTrue.ast.exists(_.id() == r.id()) &&
      ifCs.condition.l.exists { case e: Expression => isZeroTestOfIntParam(e, m); case _ => false }
  } && !m.methodReturn.toReturn.l.exists(rr => rr.astChildren.l.collectFirst { case e: Expression => unwrapCastsR15(e) }.exists {
    case c: Call => libcAllocatorNames.contains(c.name)
    case _ => false
  })

val canReturnNullMemo = scala.collection.mutable.Map.empty[Long, Boolean]
def canReturnNull(m: Method, depth: Int = 0): Boolean =
  if (depth > 3) false
  else canReturnNullMemo.getOrElseUpdate(m.id(), {
    m.methodReturn.typeFullName.contains("*") && m.methodReturn.toReturn.l.exists { r =>
      r.astChildren.l.collectFirst { case e: Expression => e }.exists {
        case lit: Literal if (lit.code.trim == "nullptr" || lit.code.trim == "0") && !precededByFatalAssert(r) && !isZeroSizeOnlyNullReturn(m, r) => true
        case i: Identifier if i.name == "NULL" && !precededByFatalAssert(r) && !isZeroSizeOnlyNullReturn(m, r) => true
        case call: Call =>
          (call.callee.l ++ resolvedVirtualCallee(call)).exists(callee => !callee.isExternal && canReturnNull(callee, depth + 1))
        case i: Identifier => NullabilityResults.nullabilityBefore(r, i.name) != NotNull && !handlesOwnNullResult(m, i.name)
        case _ => false
      }
    }
  })

lazy val nullableCalleeMethods: List[Method] = cpg.method.filterNot(_.isExternal).l.filter(m => canReturnNull(m))

val outputParamMayWriteNullMemo = scala.collection.mutable.Map.empty[(Long, Int), Boolean]
def isPointerToPointer(p: MethodParameterIn): Boolean =
  p.typeFullName.trim.endsWith("**")

def outputParamMayWriteNull(callee: Method, paramIndex: Int): Boolean =
  outputParamMayWriteNullMemo.getOrElseUpdate((callee.id(), paramIndex), {
    callee.parameter.index(paramIndex).l.headOption.exists { p =>
      isPointerToPointer(p) &&
      callee.ast.isCall.name("<operator>.assignment").l.exists { a =>
        a.argument.l.headOption.exists {
          case deref: Call if deref.name == "<operator>.indirection" =>
            deref.argument.l.headOption.exists { case i: Identifier => i.name == p.name; case _ => false }
          case _ => false
        } &&
          a.argument.l.drop(1).headOption.exists {
            case lit: Literal if lit.code.trim == "nullptr" || lit.code.trim == "0" => true
            case i: Identifier if i.name == "NULL" => true
            case _ => false
          }
      }
    }
  })

val branchCondNamesMemo = scala.collection.mutable.Map.empty[Long, List[(Int, Set[String])]]
def branchConditionNames(m: Method): List[(Int, Set[String])] = branchCondNamesMemo.getOrElseUpdate(m.id(),
  m.ast.isControlStructure.l.filter(cs => Set("IF", "WHILE", "DO").contains(cs.controlStructureType)).flatMap { cs =>
    cs.lineNumber.map(l => (l, cs.condition.ast.isIdentifier.name.l.toSet))
  })
def outParamStatusChecked(call: Call): Boolean = {
  val inCondition = call.inAstMinusLeaf.isControlStructure.l.exists { cs =>
    cs.condition.l.exists(cond => cond.id() == call.id() || cond.ast.exists(_.id() == call.id()))
  }
  inCondition || {
    val rcName: Option[String] = (call.astParent match {
      case c: Call if c.name == "<operator>.cast" => c.astParent
      case other => other
    }) match {
      case a: Call if a.name == "<operator>.assignment" => a.argument.l.headOption.collect { case i: Identifier => i.name }
      case _ => None
    }
    val line = call.lineNumber.getOrElse(Int.MinValue)
    rcName.exists { rc =>
      branchConditionNames(call.method).exists { case (l, names) => l >= line && l <= line + 10 && names.contains(rc) }
    }
  }
}

lazy val outputParamNullableOrigins: List[ApiOrigin] = cpg.call.l.flatMap { call =>
  call.argument.l.flatMap {
    case addr: Call if addr.name == "<operator>.addressOf" && !outParamStatusChecked(call) =>
      val argIdx = addr.argumentIndex
      addr.argument.l.headOption.collect { case i: Identifier => i }.flatMap { targetIdent =>
        (resolvedCallees(call) ++ resolvedVirtualCallee(call)).find(callee => outputParamMayWriteNull(callee, argIdx)).map { callee =>
          ApiOrigin(targetIdent.name, call.lineNumber.getOrElse(Int.MinValue), call.method, call.file.name.headOption.getOrElse("?"), callee.name)
        }
      }
    case _ => None
  }
}

lazy val nonExternalMethodNameCounts: Map[String, Int] =
  cpg.method.filterNot(_.isExternal).l.groupBy(_.name).view.mapValues(_.size).toMap
lazy val unresolvedCallsByName: Map[String, List[Call]] =
  cpg.call.l.filter(_.methodFullName.contains("<unresolvedNamespace>")).groupBy(_.name)
def nameOnlyUnresolvedCallSitesInto(m: Method): List[Call] =
  if (nonExternalMethodNameCounts.getOrElse(m.name, 0) == 1) unresolvedCallsByName.getOrElse(m.name, Nil) else Nil

val singleParamNullGuardMemo = scala.collection.mutable.Map.empty[Long, Option[Int]]
def singleParamNullGuardedCallee(m: Method): Option[Int] =
  singleParamNullGuardMemo.getOrElseUpdate(m.id(), {
    def isNullReturnExpr(e: Expression): Boolean = e match {
      case lit: Literal => lit.code.trim == "nullptr" || lit.code.trim == "0"
      case i: Identifier => i.name == "NULL"
      case _ => false
    }
    val nullReturns = m.methodReturn.toReturn.l.filter(r =>
      r.astChildren.l.collectFirst { case e: Expression => e }.exists(isNullReturnExpr))
    if (nullReturns.size != 1) None
    else {
      val nr = nullReturns.head
      def paramIndexOf(e: Expression): Option[Int] = e match {
        case i: Identifier => m.parameter.l.find(_.name == i.name).map(_.index)
        case _ => None
      }
      m.ast.isControlStructure.filter(cs => cs.controlStructureType == "IF" && cs.whenTrue.ast.id.toSet.contains(nr.id())).l
        .flatMap(_.condition.l).collectFirst {
          case c: Call if c.name == "<operator>.equals" && c.argument.l.size == 2 =>
            val args = c.argument.l
            if (isNullOperand(args(1))) paramIndexOf(args(0)) else if (isNullOperand(args(0))) paramIndexOf(args(1)) else None
          case c: Call if c.name == "<operator>.logicalNot" =>
            c.argument.l.headOption.flatMap(paramIndexOf)
        }.flatten
    }
  })

lazy val visibleNullableCallSites: List[Call] = nullableCalleeMethods.flatMap { callee =>
  val sites = callSitesIntoIncludingDeclOnlySiblings(callee) ++ virtualDispatchCallSitesInto(callee) ++ nameOnlyUnresolvedCallSitesInto(callee)
  singleParamNullGuardedCallee(callee) match {
    case Some(paramIdx) =>
      sites.filterNot { call =>
        call.argument.l.lift(paramIdx - 1).exists {
          case i: Identifier => hasNullCheck(call.method, i.name, Int.MinValue, call.lineNumber.getOrElse(Int.MinValue))
          case _ => false
        }
      }
    case None => sites
  }
}

lazy val visibleNullableOrigins: List[ApiOrigin] = visibleNullableCallSites.flatMap { call =>
  val assignOpt: Option[Call] = call.astParent match {
    case a: Call if a.name == "<operator>.assignment" => Some(a)
    case cast: Call if cast.name == "<operator>.cast" =>
      cast.astParent match { case a: Call if a.name == "<operator>.assignment" => Some(a); case _ => None }
    case _ => None
  }
  assignOpt.flatMap { a =>
    val args = a.argument.l
    if (args.size == 2 && args(1).code.trim != "") {
      val targetOk = args(0) match {
        case _: Identifier => true
        case t: Call => t.name == "<operator>.indirectFieldAccess" || t.name == "<operator>.fieldAccess"
        case _ => false
      }
      if (targetOk && (a.argument(2) == call || a.argument(2).ast.isCall.exists(_.id() == call.id())))
        Some(ApiOrigin(args(0).code.trim, a.lineNumber.getOrElse(Int.MinValue), a.method, a.file.name.headOption.getOrElse("?"), call.name))
      else None
    } else None
  }
}

def fieldWriteNullThroughParam(callee: Method, paramIndex: Int): List[String] =
  callee.parameter.index(paramIndex).l.headOption.toList.flatMap { p =>
    callee.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
      a.argument.l.headOption.toList.flatMap {
        case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
          fa.argument.l match {
            case List(base: Identifier, field) if base.name == p.name =>
              a.argument.l.drop(1).headOption.toList.collect {
                case lit: Literal if lit.code.trim == "nullptr" || lit.code.trim == "0" => field.code
                case i: Identifier if i.name == "NULL" => field.code
              }
            case _ => Nil
          }
        case _ => Nil
      }
    }
  }.distinct

case class NullableFieldFact(baseName: String, fieldName: String, m: Method)

lazy val sameFunctionFieldNullFacts: List[NullableFieldFact] = cpg.call.l.flatMap { call =>
  call.argument.l.flatMap {
    case addr: Call if addr.name == "<operator>.addressOf" =>
      val argIdx = addr.argumentIndex
      addr.argument.l.headOption.collect { case i: Identifier => i }.toList.flatMap { targetIdent =>
        (resolvedCallees(call) ++ resolvedVirtualCallee(call)).flatMap { callee =>
          fieldWriteNullThroughParam(callee, argIdx).map(fieldName => NullableFieldFact(targetIdent.name, fieldName, call.method))
        }
      }
    case _ => Nil
  }
}

case class ChainedNullableField(siblingBase: String, siblingField: String, innerField: String, m: Method)

lazy val chainedFieldNullFacts: List[ChainedNullableField] = sameFunctionFieldNullFacts.flatMap { fact =>
  fact.m.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
    a.argument.l.drop(1).headOption.toList.flatMap {
      case addr: Call if addr.name == "<operator>.addressOf" =>
        addr.argument.l.headOption.collect { case i: Identifier if i.name == fact.baseName => i }.toList.flatMap { _ =>
          a.argument.l.headOption.toList.collect {
            case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
              fa.argument.l match {
                case List(base: Identifier, field) => Some(ChainedNullableField(base.name, field.code, fact.fieldName, fact.m))
                case _ => None
              }
          }.flatten
        }
      case _ => Nil
    }
  }
}

val chainedFieldNullFactsAtDepthMemo = scala.collection.mutable.Map.empty[Int, List[ChainedNullableField]]
def chainedFieldNullFactsAtDepth(depth: Int): List[ChainedNullableField] =
  chainedFieldNullFactsAtDepthMemo.getOrElseUpdate(depth, {
    if (depth == 0) chainedFieldNullFacts
    else chainedFieldNullFactsAtDepth(depth - 1).flatMap { fact =>
      fact.m.ast.isCall.l.flatMap { call =>
        call.argument.l.collectFirst {
          case addr: Call if addr.name == "<operator>.addressOf" =>
            addr.argument.l.headOption.collect { case i: Identifier if i.name == fact.siblingBase => addr.argumentIndex }
        }.flatten.toList.flatMap { argIdx =>
          (resolvedCallees(call) ++ resolvedVirtualCallee(call)).flatMap { callee =>
            callee.parameter.index(argIdx).l.map(p => ChainedNullableField(p.name, fact.siblingField, fact.innerField, callee))
          }
        }
      }
    }
  })

lazy val allChainedFieldNullFacts: List[ChainedNullableField] =
  (0 to 2).flatMap(chainedFieldNullFactsAtDepth).distinct.toList

def paramHasNullGuard(m: Method, paramName: String): Boolean =
  m.ast.isCall.filter(c => guardOps.contains(c.name)).l.exists(g => g.argument.l.exists(_.code.trim == paramName)) ||
    m.ast.isIdentifier.name(paramName).l.exists(i => i.astParent.isInstanceOf[ControlStructure])

val paramUncondDerefMemo = scala.collection.mutable.Map.empty[(Long, Int), Boolean]
def paramUnconditionallyDereferenced(callee: Method, paramIndex: Int): Boolean =
  paramUncondDerefMemo.getOrElseUpdate((callee.id(), paramIndex), {
    callee.parameter.index(paramIndex).l.headOption.exists { p =>
      val derefUsesOfParam = callee.ast.isCall.filter(c =>
        (c.name == "<operator>.indirection" || c.name == "<operator>.indirectFieldAccess" || c.name == "<operator>.indirectIndexAccess") &&
          c.argument.l.headOption.exists { case i: Identifier => i.name == p.name; case _ => false }
      ).filterNot(isInsideSizeof).l
      derefUsesOfParam.nonEmpty && !paramHasNullGuard(callee, p.name)
    }
  })

def emitLowConfidenceFinding(sourceFile: String, sourceLine: Int, sinkNode: AstNode, sinkMethod: Method, summary: String): Unit = {
  val sourceStep = FlowStep(sourceFile, sourceLine, sourceLine, sourceLine, sinkMethod.name, "")
  val sinkStep = FlowStep.ofWidened(sinkNode, sinkMethod)
  emitter.emit(Low, sourceStep, sinkStep, List(sinkStep), Some(summary))
}

cpg.call.l.foreach { call =>
  call.argument.l.foreach {
    case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
      fa.argument.l match {
        case List(outerBase: Call, innerField) if outerBase.name == "<operator>.fieldAccess" || outerBase.name == "<operator>.indirectFieldAccess" =>
          outerBase.argument.l match {
            case List(base: Identifier, midField) =>
              allChainedFieldNullFacts.find(f => f.siblingBase == base.name && f.siblingField == midField.code &&
                f.innerField == innerField.code && f.m.id() == call.method.id())
                .foreach { _ =>
                  (resolvedCallees(call) ++ resolvedVirtualCallee(call)).headOption.foreach { callee =>
                    if (paramUnconditionallyDereferenced(callee, fa.argumentIndex)) {
                      val callLine = call.lineNumber.getOrElse(Int.MinValue)
                      val summary = s"'${fa.code}' passed to ${callee.name}() at line $callLine, which dereferences that parameter unconditionally - '${fa.code}' was traced to a NULL field write via '${base.name}', with no NULL-check before the call (low confidence: field-chain relay)"
                      emitLowConfidenceFinding(call.file.name.headOption.getOrElse("?"), callLine, call, call.method, summary)
                    }
                  }
                }
            case _ => ()
          }
        case _ => ()
      }
    case _ => ()
  }
}

val nonNullContractArgs: Map[String, Int] = Map(
  "strrchr" -> 1, "strchr" -> 1, "strlen" -> 1, "strdup" -> 1, "strcmp" -> 1,
  "strcasecmp" -> 1, "strstr" -> 1
)
def callerMayPassNull(m: Method, paramIndex: Int): Boolean =
  callSitesIntoIncludingDeclOnlySiblings(m).exists { call =>
    call.argument.l.find(_.argumentIndex == paramIndex).exists {
      case l: Literal => l.code.trim == "0" || l.code.trim == "nullptr"
      case i: Identifier => i.name == "NULL" || NullabilityResults.nullabilityBefore(call, i.name) != NotNull
      case _ => false
    }
  }
cpg.method.l.filterNot(_.isExternal).foreach { m =>
  m.parameter.l.filter(_.typeFullName.trim.endsWith("*")).filter(p => callerMayPassNull(m, p.index)).foreach { p =>
    val callsIntoContract = m.ast.isCall.name(nonNullContractArgs.keys.toSeq*).l.filter { c =>
      val argIdx = nonNullContractArgs(c.name)
      c.argument.l.exists(a => a.argumentIndex == argIdx && (a match { case i: Identifier => i.name == p.name; case _ => false }))
    }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    callsIntoContract.headOption.foreach { firstUse =>
      val useLine = firstUse.lineNumber.getOrElse(Int.MaxValue)
      if (!hasNullCheck(m, p.name, Int.MinValue, useLine) &&
          !(isAndChainNullGuarded(firstUse, p.name) || isOrChainNullGuarded(firstUse, p.name) || isTernaryNullGuarded(firstUse, p.name))) {
        val summary = s"parameter '${p.name}' passed to ${firstUse.name}() (requires a non-NULL argument) at line $useLine with no NULL-check found in this function"
        val question = s"Parameter '${p.name}' is passed directly to ${firstUse.name}() at line $useLine, which has undefined behavior on a NULL argument - " +
          s"this checker's own search found no NULL-check on '${p.name}' anywhere in this function. Given everything shown, is it provably " +
          s"safe to assume '${p.name}' is never NULL when this function is called (e.g. a documented non-null contract, or every call site already " +
          s"checks it before calling)? If you cannot be sure from what's shown, answer UNSAFE."
        emitFindingOracleGated(m.file.name.headOption.getOrElse("?"), useLine, firstUse, m, summary, recordNullAmbiguous(useLine, p.name, m, question))
      }
    }
  }
}

(apiOrigins ++ visibleNullableOrigins ++ outputParamNullableOrigins).foreach { o =>
  apiUses(o).headOption.foreach { case (use, useLine) =>
    if (!apiOriginGuardedBefore(o, use)) {
      val summary = s"pointer '${o.code}' returned by ${o.api}() at line ${o.line} (may be NULL), used at line $useLine with no NULL-check in between"
      val question = s"Pointer '${o.code}' returned by ${o.api}() at line ${o.line} (an API that may return " +
        s"NULL), used at line $useLine - this checker's own structural check found no NULL-check in between - " +
        s"is this specific use provably safe from a NULL pointer here, given everything in this function?"
      emitFindingOracleGated(o.file, o.line, use, o.method, summary, recordNullAmbiguous(useLine, o.code, o.method, question))
    }
  }
}

emitter.close()
LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
