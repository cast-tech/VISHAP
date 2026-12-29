// CWE-127: buffer underread (reads before the start of a buffer).
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, ControlStructure, Expression, FieldIdentifier, Identifier, Literal, MethodRef, Method}
import CheckerCommon._
import CheckerDSL._

val mutatingOpNames: Set[String] = Set(
  "<operator>.postIncrement", "<operator>.preIncrement",
  "<operator>.postDecrement", "<operator>.preDecrement",
  "<operator>.assignmentPlus", "<operator>.assignmentMinus",
  "<operator>.assignmentMultiplication", "<operator>.assignmentDivision"
)
val mutatingCallsInMethodMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
def mutatingCallsInMethod(m: Method): List[Call] =
  mutatingCallsInMethodMemo.getOrElseUpdate(m.id(), m.ast.isCall.filter(c => mutatingOpNames.contains(c.name)).l)

def literalIntValue(e: Expression): Option[Int] = e match {
  case lit: Literal =>
    scala.util.Try(lit.code.trim.stripSuffix("L").stripSuffix("U").stripSuffix("u").toInt).toOption
  case i: Identifier if MacroConstants.valueOf(i.name).isDefined =>
    MacroConstants.valueOf(i.name).map(_.toInt)
  case c: Call if MacroConstants.valueOf(c.name).isDefined =>
    MacroConstants.valueOf(c.name).map(_.toInt)
  case c: Call if c.name == "<operator>.subtraction" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a - b else None
  case c: Call if c.name == "<operator>.addition" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a + b else None
  case c: Call if c.name == "<operator>.minus" && c.argument.l.size == 1 =>
    literalIntValue(c.argument(1)).map(v => -v)
  case c: Call if c.name == "<operator>.multiplication" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a * b else None
  case c: Call if c.name == "<operator>.sizeOf" && c.argument.l.size == 1 =>
    c.argument(1) match {
      case i: Identifier => fixedWidthTypeByteSizes.get(i.name.replaceAll("\\s+", "").toLowerCase)
      case _ => None
    }
  case i: Identifier =>
    val m = i.method
    val refLine = i.lineNumber.getOrElse(Int.MinValue)
    val assigns = CapacityResolution.allAssignmentCallsInMethod(m).filter { a =>
      a.argument.l.headOption.exists { case id: Identifier => id.name == i.name; case _ => false } &&
      a.lineNumber.getOrElse(Int.MaxValue) < refLine
    }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    if (assigns.isEmpty) i.file.name.headOption.flatMap(fn => resolvesToLiteralConstGlobal(i.name, fn))
    else {
    val liveAssigns = assigns.filter(a => branchStatus(a) != Dead)
    val anyRealBranch = liveAssigns.exists(a => branchStatus(a) == RealBranch)
    val localResolved =
      if (anyRealBranch) None
      else liveAssigns.lastOption.flatMap { a =>
        val everMutated = mutatingCallsInMethod(m).exists { c =>
          c.argument.l.headOption.exists { case id: Identifier => id.name == i.name; case _ => false }
        }
        if (everMutated) None
        else a.argument.l.drop(1).headOption.flatMap(literalIntValue)
      }
    localResolved
    }
  case _ => None
}

def sizeofBasicType(e: Expression): Option[Int] = e match {
  case i: Identifier => fixedWidthTypeByteSizes.get(i.name.replaceAll("\\s+", "").toLowerCase)
  case _ => None
}

def literalIntValueForGlobalScan(e: Expression): Option[Int] = e match {
  case lit: Literal =>
    scala.util.Try(lit.code.trim.stripSuffix("L").stripSuffix("U").stripSuffix("u").toInt).toOption
  case i: Identifier if MacroConstants.valueOf(i.name).isDefined =>
    MacroConstants.valueOf(i.name).map(_.toInt)
  case c: Call if MacroConstants.valueOf(c.name).isDefined =>
    MacroConstants.valueOf(c.name).map(_.toInt)
  case c: Call if c.name == "<operator>.subtraction" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValueForGlobalScan(args(0)); b <- literalIntValueForGlobalScan(args(1)) } yield a - b else None
  case c: Call if c.name == "<operator>.addition" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValueForGlobalScan(args(0)); b <- literalIntValueForGlobalScan(args(1)) } yield a + b else None
  case c: Call if c.name == "<operator>.multiplication" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValueForGlobalScan(args(0)); b <- literalIntValueForGlobalScan(args(1)) } yield a * b else None
  case c: Call if c.name == "<operator>.minus" && c.argument.l.size == 1 =>
    literalIntValueForGlobalScan(c.argument(1)).map(v => -v)
  case c: Call if c.name == "<operator>.sizeOf" && c.argument.l.size == 1 =>
    sizeofBasicType(c.argument(1))
  case _ => None
}

lazy val literalConstGlobalByNameFile: Map[(String, String), Int] =
  cpg.call.filter(_.name == "<operator>.assignment").l
    .filter(c => Option(c.method).exists(_.name == "<global>"))
    .flatMap { a =>
      for {
        fileName <- a.file.name.headOption
        name <- a.argument.l.headOption.collect { case i: Identifier => i.name }
        v <- a.argument.l.drop(1).headOption.flatMap(literalIntValueForGlobalScan)
      } yield ((name, fileName), v)
    }
    .groupBy(_._1)
    .view.mapValues(_.head._2)
    .toMap

def resolvesToLiteralConstGlobal(name: String, fileName: String): Option[Int] =
  literalConstGlobalByNameFile.get((name, fileName))

lazy val fixedWidthTypeByteSizes: Map[String, Int] = Map(
  "char" -> 1, "unsignedchar" -> 1, "signedchar" -> 1, "uint8_t" -> 1, "int8_t" -> 1,
  "u_char" -> 1, "byte" -> 1, "bool" -> 1, "_Bool" -> 1,
  "short" -> 2, "unsignedshort" -> 2, "uint16_t" -> 2, "int16_t" -> 2,
  "int" -> 4, "unsignedint" -> 4, "uint32_t" -> 4, "int32_t" -> 4, "float" -> 4,
  "uint64_t" -> 8, "int64_t" -> 8, "double" -> 8,
  "wchar_t" -> 4
)

def newArrayCount(rhsCall: Call): Option[Int] = {
  val code = rhsCall.code
  val open = code.indexOf('[')
  val close = code.lastIndexOf(']')
  val folded =
    if (open >= 0 && close > open)
      CapacityResolution.foldConstExpr(code.substring(open + 1, close)).filter(v => v > 0 && v <= Int.MaxValue).map(_.toInt)
    else None
  folded.orElse(rhsCall.ast.isLiteral.code.headOption.flatMap(c => scala.util.Try(c.toInt).toOption))
}

def declaredArraySize(identName: String, m: Method, beforeLine: Int = Int.MaxValue, depth: Int = 0): Option[Int] = {
  if (depth > 15) None
  else {
  val directCandidates = m.local.name(identName).l
  val directScopedLocal = directCandidates.filter(_.lineNumber.getOrElse(Int.MaxValue) <= beforeLine)
    .sortBy(_.lineNumber.getOrElse(Int.MinValue)).lastOption
    .orElse(directCandidates.headOption)
  val direct = directScopedLocal.map(_.typeFullName).flatMap { t =>
    CapacityResolution.firstArrayDim(t).orElse("""\[(\d+)\]""".r.findFirstMatchIn(t).flatMap(_.group(1).toIntOption))
  }
  direct.orElse {
    val assigns = assignsIncludingAliases(identName, m, beforeLine).sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    assigns.lastOption.flatMap { a =>
      val assignLine = a.lineNumber.getOrElse(Int.MinValue)
      a.argument.l.drop(1).headOption.map(unwrapCastLocal).flatMap {
        case rhsIdent: Identifier =>
          declaredArraySize(rhsIdent.name, m, assignLine, depth + 1)
        case rhsCall: Call if Set("malloc", "alloca", "_alloca", "ALLOCA", "OPENSSL_malloc", "OPENSSL_zalloc", "av_malloc", "av_mallocz").contains(rhsCall.name) =>
          rhsCall.argument.l.headOption
            .orElse(rhsCall.ast.isCall.name("alloca", "_alloca", "ALLOCA").argument(1).headOption)
            .flatMap(literalIntValue)
        case rhsCall: Call if Set("calloc", "OPENSSL_calloc", "av_calloc", "av_malloc_array", "av_mallocz_array").contains(rhsCall.name) && rhsCall.argument.l.size >= 2 =>
          val cargs = rhsCall.argument.l
          for { a1 <- literalIntValue(cargs(0)); a2 <- literalIntValue(cargs(1)) } yield a1 * a2
        case rhsCall: Call if Set("av_memdup", "av_realloc").contains(rhsCall.name) && rhsCall.argument.l.size >= 2 =>
          literalIntValue(rhsCall.argument.l(1))
        case rhsCall: Call if rhsCall.name == "av_realloc_array" && rhsCall.argument.l.size >= 3 =>
          val cargs = rhsCall.argument.l
          for { a1 <- literalIntValue(cargs(1)); a2 <- literalIntValue(cargs(2)) } yield a1 * a2
        case rhsCall: Call if rhsCall.name == "<operator>.new" =>
          for {
            count <- newArrayCount(rhsCall)
            elemTypeName <- rhsCall.ast.isIdentifier.name.headOption
            elemSize <- fixedWidthTypeByteSizes.get(elemTypeName.replaceAll("\\s+", "").toLowerCase)
          } yield count * elemSize
        case derefCall: Call if derefCall.name == "<operator>.indirection" && derefCall.argument.l.size == 1 =>
          derefCall.argument(1) match {
            case ptrIdent: Identifier =>
              resolvesAddressOfTarget(ptrIdent.name, m).flatMap(baseVar => declaredArraySize(baseVar, m, assignLine, depth + 1))
            case _ => None
          }
        case _ => None
      }
    }
  }
  }
}
def unwrapCastLocal(e: Expression): Expression = e match {
  case c: Call if c.name == "<operator>.cast" && c.argument.l.size == 2 => c.argument(2)
  case other => other
}

def isNegativeIndexGuarded(indexVarName: String, m: Method, sinkLine: Int): Boolean = {
  val geOps = Set("<operator>.greaterEqualsThan")
  val gtOps = Set("<operator>.greaterThan")
  val leOps = Set("<operator>.lessEqualsThan")
  val ltOps = Set("<operator>.lessThan")
  val allOps = geOps ++ gtOps ++ leOps ++ ltOps
  m.ast.isCall.name(allOps.toSeq: _*).l.exists { g =>
    val gLine = g.lineNumber.getOrElse(Int.MaxValue)
    val args = g.argument.l
    if (args.size != 2) false
    else {
      val provesNonNegative =
        if (geOps.contains(g.name) && matchesIdent(args(0), indexVarName)) literalIntValue(args(1)).exists(_ <= 0)
        else if (gtOps.contains(g.name) && matchesIdent(args(0), indexVarName)) literalIntValue(args(1)).exists(_ < 0)
        else if (leOps.contains(g.name) && matchesIdent(args(1), indexVarName)) literalIntValue(args(0)).exists(_ <= 0)
        else if (ltOps.contains(g.name) && matchesIdent(args(1), indexVarName)) literalIntValue(args(0)).exists(_ < 0)
        else false
      provesNonNegative && gLine <= sinkLine && !indexReassignedBetween(m, indexVarName, gLine, sinkLine)
    }
  }
}

def readIndexAccess = cpg.call.filter(_.name == "<operator>.indirectIndexAccess").filterNot(isAssignTarget)
lazy val readIndexAccessMaterialized: List[Call] = readIndexAccess.l
def sink = readIndexAccessMaterialized.iterator.argument(2)

def resolveArraySize(sinkExpr: Expression): Option[Int] = sinkExpr.astParent match {
  case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
    iac.argument.l.headOption.collect { case i: Identifier => i.name }.flatMap(n => declaredArraySize(n, iac.method))
  case _ => None
}

def isProvablyNonNegative(e: Expression): Boolean = e match {
  case c: Call if c.name == "<operator>.and" && c.argument.l.size == 2 =>
    literalIntValue(c.argument(1)).exists(_ >= 0) || literalIntValue(c.argument(2)).exists(_ >= 0)
  case i: Identifier =>
    val t = i.typeFullName
    t.contains("unsigned") || t == "size_t" || t.startsWith("uint") || t == "uintptr_t"
  case _ => false
}

def valueSummary(sizeOpt: Option[Int], idxOpt: Option[Int]): String = {
  val s1 = sizeOpt.map(v => s"$v elements (resolved)").getOrElse("unresolved")
  val s2 = idxOpt.map(v => s"$v (resolved)").getOrElse("unresolved")
  s"array size: $s1; index: $s2"
}

val allSinks = sink.l
val (literalIndexed, nonLiteralIndexedRaw) = allSinks.partition(s => literalIntValue(s).isDefined)

import ValueRangeQueryApi._
new ValueRangeCpgPass(cpg).createAndApply()

import InterproceduralVRAQueryApi._
InterproceduralVRA.run(cpg)

def vraClassify(sinkExpr: Expression): Option[(Boolean, String)] = sinkExpr.valueRange match {
  case Bottom => Some((true, "sink unreachable: VRA proves the guarding condition cannot hold"))
  case Range(Finite(lo), Finite(hi)) if hi < 0 =>
    Some((false, s"VRA-resolved index range [$lo, $hi] (always negative)"))
  case Range(Finite(lo), Finite(hi)) if lo >= 0 =>
    Some((true, s"VRA-resolved index range [$lo, $hi] (always non-negative)"))
  case _ =>
    sinkExpr.valueRangeCrossFn match {
      case Range(Finite(lo), Finite(hi)) if hi < 0 =>
        Some((false, s"VRA cross-function-resolved index range [$lo, $hi] (always negative)"))
      case Range(Finite(_), Finite(_)) =>
        sinkExpr.valueRangeCrossFnClosed match {
          case Some(Range(Finite(lo), Finite(hi))) if lo >= 0 =>
            Some((true, s"VRA cross-function-resolved (closed caller set) index range [$lo, $hi] (always non-negative)"))
          case _ => None
        }
      case _ => None
    }
}

lazy val vraDecided: List[(Expression, Boolean, String)] =
  if (totalParameterCount <= adaptiveThreshold)
    nonLiteralIndexedRaw.flatMap(s => vraClassify(s).map { case (safe, summary) => (s, safe, summary) })
  else Nil
val vraDecidedIds = vraDecided.map(_._1.id()).toSet
val nonLiteralIndexed = nonLiteralIndexedRaw.filterNot(s => vraDecidedIds.contains(s.id()))

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def recordOverreadAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "overread_safety", question)
  (identName, sinkLine)
}

def validatedViaCallee(sinkExpr: Expression): Boolean = sinkExpr match {
  case idx: Identifier =>
    val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
    idx.method.ast.isCall.filter(_.name == "<operator>.assignment").l
      .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == idx.name; case _ => false })
      .filter(_.lineNumber.getOrElse(Int.MaxValue) < sinkLine)
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption
      .flatMap(_.argument.l.drop(1).headOption)
      .collect { case callExpr: Call => callExpr }
      .exists { callExpr =>
        val callees = resolvedCallees(callExpr).filterNot(_.isExternal)
        callees.nonEmpty && callees.forall { callee =>
          val calleeSummary = FunctionSummaryQueryApi.summaryFor(callee)
          callExpr.argument.l.exists { arg =>
            val pos = arg.argumentIndex
            calleeSummary.complete && calleeSummary.validatesParams.contains(pos) &&
              calleeSummary.taintPassThroughParams.contains(pos)
          }
        }
      }
  case _ => false
}
def emit(confidence: String, summary: String, elems: List[Expression]): Unit = {
  val conf = confidence match { case "high" => High; case "low" => Low; case _ => Medium }
  emitter.emit(conf, elems.map(FlowStep.of), Some(summary))
}
def emitOracleGated(confidence: String, summary: String, elems: List[Expression], oracleKey: (String, Int)): Unit = {
  val conf = confidence match { case "high" => High; case "low" => Low; case _ => Medium }
  emitter.emitOracleGated(conf, elems.map(FlowStep.of), Some(summary), Map.empty, oracleKey)
}

var taintedSinkIds: Set[Long] = Set.empty

def subtractionIndexOperands(e: Expression): Option[(Expression, Int)] = e match {
  case c: Call if c.name == "<operator>.subtraction" =>
    c.argument.l match {
      case List(x, nLit) => literalIntValue(nLit).filter(_ > 0).map(n => (x, n))
      case _ => None
    }
  case _ => None
}

def isGuardedAgainstSubtractionUnderflow(x: Expression, n: Int, m: Method, sinkLine: Int): Boolean = {
  val geOps = Set("<operator>.greaterEqualsThan")
  val gtOps = Set("<operator>.greaterThan")
  val xCode = x.code
  m.ast.isCall.name((geOps ++ gtOps).toSeq*).l.exists { g =>
    val gLine = g.lineNumber.getOrElse(Int.MaxValue)
    val args = g.argument.l
    args.size == 2 && gLine <= sinkLine && {
      (geOps.contains(g.name) && args(0).code == xCode && literalIntValue(args(1)).exists(_ >= n)) ||
      (gtOps.contains(g.name) && args(0).code == xCode && literalIntValue(args(1)).exists(_ >= n - 1))
    }
  }
}

def isProvenSafeSubtraction(x: Expression, n: Int): Boolean = x.valueRange match {
  case Range(Finite(lo), _) => lo >= n
  case _ => false
}

def enclosingLogicalOr(n: AstNode, depth: Int = 0): Option[Call] = {
  if (depth > 12) None
  else scala.util.Try(n.astParent).toOption match {
    case Some(c: Call) if c.name == "<operator>.logicalOr" => Some(c)
    case Some(p: Expression) => enclosingLogicalOr(p, depth + 1)
    case _ => None
  }
}

def isZeroCheckOf(e: Expression, xCode: String): Boolean = e match {
  case c: Call if c.name == "<operator>.equals" =>
    val args = c.argument.l
    args.size == 2 && ((args(0).code == xCode && literalIntValue(args(1)).contains(0)) ||
      (args(1).code == xCode && literalIntValue(args(0)).contains(0)))
  case c: Call if c.name == "<operator>.logicalNot" =>
    c.argument.l.headOption.exists(_.code == xCode)
  case _ => false
}

def isDisjunctiveZeroGuarded(x: Expression, n: Int, sinkExpr: Expression): Boolean =
  n == 1 && enclosingLogicalOr(sinkExpr).exists { orCall =>
    val args = orCall.argument.l
    args.size == 2 &&
      args.drop(1).headOption.exists(rhs => rhs.ast.toList.exists(_.id() == sinkExpr.id())) &&
      args.headOption.exists(isZeroCheckOf(_, x.code))
  }

def classifyAndEmit(f: io.joern.dataflowengineoss.language.Path): Unit = {
  f.elements.lastOption match {
    case Some(sinkExpr: Expression) =>
      taintedSinkIds = taintedSinkIds + sinkExpr.id()
      val elems = f.elements.l.collect { case e: Expression => e }
      val arraySizeOpt = resolveArraySize(sinkExpr)
      if (arraySizeOpt.isDefined && !isProvablyNonNegative(sinkExpr) && !validatedViaCallee(sinkExpr) && !isInsideAssertLikeCall(sinkExpr)) {
        sinkExpr match {
          case idx: Identifier =>
            val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
            val question = s"The array read index `${idx.name}` here indexes an array whose capacity is " +
              s"resolved to ${arraySizeOpt.getOrElse("?")} elements, and the index isn't provably non-negative " +
              s"by this checker's own structural check - is this specific read provably within bounds (index " +
              s">= 0) here, given everything in this function?"
            emitOracleGated("medium", valueSummary(arraySizeOpt, None), elems, recordOverreadAmbiguous(sinkLine, idx.name, idx.method, question))
          case _ => emit("medium", valueSummary(arraySizeOpt, None), elems)
        }
      }
    case _ => ()
  }
}

val stackAllocNames = Set("alloca", "_alloca", "ALLOCA")
def isBufferOriginCall(c: Call): Boolean =
  List("malloc", "calloc", "realloc", "<operator>.new").contains(c.name) || stackAllocNames.contains(c.name)

def isRecognizedBuffer(identName: String, m: Method): Boolean =
  declaredArraySize(identName, m).isDefined ||
  CapacityResolution.allAssignmentCallsInMethod(m).exists { a =>
    a.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false } &&
    a.argument.l.drop(1).headOption.exists {
      case c: Call if isBufferOriginCall(c) => true
      case cast: Call if cast.name == "<operator>.cast" =>
        cast.argument.l.drop(1).headOption.exists {
          case c: Call => isBufferOriginCall(c)
          case _ => false
        }
      case _ => false
    }
  }

def resolvesToPositiveOffset(identName: String, m: Method, beforeLine: Int): Option[(String, Int)] = {
  val assigns = assignsIncludingAliases(identName, m, beforeLine)
  val liveAssigns = assigns.filter(a => branchStatus(a) != Dead)
  liveAssigns.lastOption.flatMap { a =>
    a.argument.l.drop(1).headOption.flatMap {
      case add: Call if add.name == "<operator>.addition" =>
        val addArgs = add.argument.l
        if (addArgs.size == 2) {
          val bufNameOpt = addArgs(0) match { case i: Identifier => Some(i.name); case _ => None }
          val offsetOpt = literalIntValue(addArgs(1))
          (bufNameOpt, offsetOpt) match {
            case (Some(bufName), Some(offset)) if offset > 0 && isRecognizedBuffer(bufName, m) => Some((bufName, offset))
            case _ => None
          }
        } else None
      case _ => None
    }
  }
}

def offsetAbsorbsNegativeIndex(sinkExpr: Expression, idx: Int): Boolean =
  sinkExpr.astParent match {
    case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
      iac.argument(1) match {
        case baseIdent: Identifier =>
          resolvesToPositiveOffset(baseIdent.name, baseIdent.method, sinkExpr.lineNumber.getOrElse(Int.MaxValue))
            .exists { case (_, offset) => offset + idx >= 0 }
        case _ => false
      }
    case _ => false
  }

def literalBoolCondition(condExpr: Expression): Option[Boolean] = condExpr match {
  case lit: Literal =>
    val c = lit.code.trim
    if (c == "1" || c == "true") Some(true)
    else if (c == "0" || c == "false") Some(false)
    else None
  case c: Call if c.argument.l.size == 2 =>
    val args = c.argument.l
    val opOpt: Option[(Int, Int) => Boolean] = c.name match {
      case "<operator>.equals"            => Some(_ == _)
      case "<operator>.notEquals"         => Some(_ != _)
      case "<operator>.lessThan"          => Some(_ < _)
      case "<operator>.lessEqualsThan"    => Some(_ <= _)
      case "<operator>.greaterThan"       => Some(_ > _)
      case "<operator>.greaterEqualsThan" => Some(_ >= _)
      case _ => None
    }
    for { op <- opOpt; a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield op(a, b)
  case _ => None
}

sealed trait BranchStatus
case object Transparent extends BranchStatus
case object Dead extends BranchStatus
case object RealBranch extends BranchStatus

def branchStatus(node: AstNode): BranchStatus = node.astParent match {
  case m: Method => Transparent
  case cs: ControlStructure if cs.controlStructureType == "IF" =>
    val condLitOpt = cs.condition.headOption.flatMap {
      case e: Expression => literalBoolCondition(e)
      case _ => None
    }
    val nodeId = node.id()
    condLitOpt match {
      case Some(true)  => if (cs.whenTrue.ast.id.toSet.contains(nodeId)) branchStatus(cs) else Dead
      case Some(false) => if (cs.whenFalse.ast.id.toSet.contains(nodeId)) branchStatus(cs) else Dead
      case None        => RealBranch
    }
  case cs: ControlStructure => RealBranch
  case other => branchStatus(other)
}

lazy val pointerCallSites: List[Call] = cpg.call.filter(_.name == "<operator>.pointerCall").l

lazy val pointerCallsByTarget: Map[String, List[Call]] =
  pointerCallSites.flatMap { pc =>
    pc.receiver.headOption.collect { case i: Identifier => i.name }.flatMap { ptrName =>
      pc.method.ast.isCall.filter(_.name == "<operator>.assignment").l
        .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == ptrName; case _ => false })
        .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
        .lastOption
        .flatMap(_.argument.l.drop(1).headOption)
        .collect { case mr: MethodRef => mr.methodFullName }
    }.map(t => (t, pc))
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

def virtualCallSitesInto(m: Method): List[Call] = pointerCallsByTarget.getOrElse(m.fullName, Nil)

val addrTargetsByMethod = scala.collection.mutable.Map.empty[Long, Map[String, String]]
def addrTargetsIn(m: Method): Map[String, String] =
  addrTargetsByMethod.getOrElseUpdate(m.id(),
    CapacityResolution.allAssignmentCallsInMethod(m)
      .flatMap(a => a.argument.l.headOption.collect { case i: Identifier => (i.name, a) })
      .groupBy(_._1).toList.flatMap { case (name, xs) =>
        xs.map(_._2).sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption
          .flatMap(_.argument.l.drop(1).headOption)
          .collect {
            case c: Call if c.name == "<operator>.addressOf" && c.argument.l.size == 1 =>
              c.argument(1) match { case i: Identifier => Some(i.name); case _ => None }
          }.flatten.map(t => (name, t))
      }.toMap)
def resolvesAddressOfTarget(identName: String, m: Method): Option[String] = addrTargetsIn(m).get(identName)

def resolvesToParamName(identName: String, m: Method, depth: Int = 0): Option[String] = {
  if (depth > 10) None
  else if (m.parameter.name(identName).nonEmpty) Some(identName)
  else
    CapacityResolution.allAssignmentCallsInMethod(m)
      .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false })
      .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      .lastOption
      .flatMap(_.argument.l.drop(1).headOption.map(unwrapCastLocal))
      .collect { case i: Identifier if i.name != identName => i.name }
      .flatMap(resolvesToParamName(_, m, depth + 1))
}

val callInMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
def callInCached(m: Method): List[Call] = callInMemo.getOrElseUpdate(m.id(), m.callIn.l)

def aliasNamesFor(identName: String, m: Method): Set[String] =
  addrTargetsIn(m).collect { case (n, t) if t == identName && n != identName => n }.toSet

def assignsIncludingAliases(identName: String, m: Method, beforeLine: Int): List[Call] = {
  val aliases = aliasNamesFor(identName, m)
  CapacityResolution.allAssignmentCallsInMethod(m).filter { a =>
    a.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
      a.argument.l.headOption.exists {
        case id: Identifier => id.name == identName
        case derefCall: Call if derefCall.name == "<operator>.indirection" && derefCall.argument.l.size == 1 =>
          derefCall.argument(1) match { case i: Identifier => aliases.contains(i.name); case _ => false }
        case _ => false
      }
  }
}

def isUnionType(typeFullName: String): Boolean =
  cpg.typeDecl.filter(_.fullName == typeFullName).code.headOption.exists { c =>
    c.replaceFirst("(?s)^\\s*typedef\\s+", "").trim.startsWith("union")
  }

def resolvesUnionFieldAlias(fieldAccessCall: Call, m: Method, beforeLine: Int): Option[String] = {
  val args = fieldAccessCall.argument.l
  if (args.size != 2) None
  else (args(0), args(1)) match {
    case (baseIdent: Identifier, fieldId: FieldIdentifier) =>
      val isUnion = m.local.name(baseIdent.name).typeFullName.headOption.exists(isUnionType)
      if (!isUnion) None
      else
        CapacityResolution.allAssignmentCallsInMethod(m)
          .filter { a =>
            a.lineNumber.getOrElse(Int.MaxValue) < beforeLine &&
              (a.argument.l.headOption match {
                case Some(fa: Call) if fa.name == "<operator>.fieldAccess" =>
                  fa.argument.l match {
                    case List(bi: Identifier, fi: FieldIdentifier) => bi.name == baseIdent.name && fi.code != fieldId.code
                    case _ => false
                  }
                case _ => false
              })
          }
          .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          .lastOption
          .flatMap(_.argument.l.drop(1).headOption)
          .collect { case i: Identifier => i.name }
    case _ => None
  }
}

def resolvesToUnderflowOffset(identName: String, m: Method, beforeLine: Int, depth: Int = 0): Option[(String, Int)] = {
  if (depth > 15) None
  else {
  val assigns = assignsIncludingAliases(identName, m, beforeLine)
  val liveAssigns = assigns.filter(a => branchStatus(a) != Dead)
  def underflowOf(a: Call): Option[(String, Int)] = {
    val assignLine = a.lineNumber.getOrElse(Int.MinValue)
    a.argument.l.drop(1).headOption.flatMap {
      case sub: Call if sub.name == "<operator>.subtraction" =>
        val subArgs = sub.argument.l
        if (subArgs.size == 2) {
          val bufNameOpt = subArgs(0) match { case i: Identifier => Some(i.name); case _ => None }
          val offsetOpt = literalIntValue(subArgs(1))
          (bufNameOpt, offsetOpt) match {
            case (Some(bufName), Some(offset)) if offset > 0 && isRecognizedBuffer(bufName, m) => Some((bufName, offset))
            case _ => None
          }
        } else None
      case rhsIdent: Identifier =>
        val isReference = (m.local.name(identName).typeFullName.headOption orElse m.parameter.name(identName).typeFullName.headOption).exists(_.endsWith("&"))
        resolvesToUnderflowOffset(rhsIdent.name, m, if (isReference) beforeLine else assignLine, depth + 1)
      case derefCall: Call if derefCall.name == "<operator>.indirection" && derefCall.argument.l.size == 1 =>
        derefCall.argument(1) match {
          case ptrIdent: Identifier =>
            resolvesAddressOfTarget(ptrIdent.name, m)
              .flatMap(baseVar => resolvesToUnderflowOffset(baseVar, m, assignLine, depth + 1))
              .orElse {
                val paramIndexOpt = resolvesToParamName(ptrIdent.name, m).flatMap(pn => m.parameter.name(pn).index.headOption)
                paramIndexOpt.flatMap { paramIndex =>
                  (if (totalParameterCount <= adaptiveThreshold) callInCached(m) ++ virtualCallSitesInto(m) ++ virtualDispatchCallSitesInto(m) else callInCached(m)).iterator.flatMap { call =>
                    call.argument.l.collectFirst { case e: Expression if e.argumentIndex == paramIndex => e }.flatMap {
                      case addrOf: Call if addrOf.name == "<operator>.addressOf" && addrOf.argument.l.size == 1 =>
                        addrOf.argument(1) match {
                          case callerIdent: Identifier =>
                            resolvesToUnderflowOffsetCrossFn(callerIdent.name, call.method, call.lineNumber.getOrElse(Int.MaxValue), depth + 1)
                          case _ => None
                        }
                      case _ => None
                    }
                  }.nextOption()
                }
              }
          case _ => None
        }
      case fieldAccessCall: Call if fieldAccessCall.name == "<operator>.fieldAccess" =>
        resolvesUnionFieldAlias(fieldAccessCall, m, assignLine).flatMap(baseVar => resolvesToUnderflowOffset(baseVar, m, assignLine, depth + 1))
      case _ => None
    }
  }
  val hasRealBranchAmbiguity = liveAssigns.exists(a => branchStatus(a) == RealBranch)
  val candidates = if (hasRealBranchAmbiguity) liveAssigns else liveAssigns.sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption.toList
  candidates.iterator.flatMap(underflowOf).nextOption()
  }
}

def namespacePrefixOpt(m: Method): Option[String] = {
  val fn = m.fullName
  val dotIdx = fn.indexOf('.')
  if (dotIdx >= 0) Some(fn.substring(0, dotIdx)) else None
}

lazy val globalWritesByNameType: Map[(String, String), List[(Method, String, Int)]] =
  cpg.call.filter(_.name == "<operator>.assignment").l.flatMap { a2 =>
    a2.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }.flatMap { globalIdent =>
      a2.argument.l.drop(1).headOption.collect { case wi: Identifier => wi }.map { writerRhsIdent =>
        ((globalIdent.name, globalIdent.typeFullName), (a2.method, writerRhsIdent.name, a2.lineNumber.getOrElse(Int.MaxValue)))
      }
    }
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

val resolvesToUnderflowOffsetCrossFnMemo: scala.collection.mutable.Map[(String, Long, Int), (String, Int)] = scala.collection.mutable.Map.empty
val resolvesToUnderflowOffsetCrossFnMemoNoneAt = scala.collection.mutable.Map.empty[(String, Long, Int), Int]
def resolvesToUnderflowOffsetCrossFn(identName: String, m: Method, beforeLine: Int, depth: Int = 0): Option[(String, Int)] = {
  val memoKey = (identName, m.id(), beforeLine)
  resolvesToUnderflowOffsetCrossFnMemo.get(memoKey) match {
    case cached @ Some(_) => cached
    case None if resolvesToUnderflowOffsetCrossFnMemoNoneAt.get(memoKey).exists(_ <= depth) => None
    case None => resolvesToUnderflowOffsetCrossFnUncached(identName, m, beforeLine, depth) match {
      case result @ Some(v) => resolvesToUnderflowOffsetCrossFnMemo(memoKey) = v; result
      case none => resolvesToUnderflowOffsetCrossFnMemoNoneAt(memoKey) = depth; none
    }
  }
}

def resolvesToUnderflowOffsetCrossFnUncached(identName: String, m: Method, beforeLine: Int, depth: Int): Option[(String, Int)] =
  resolvesToUnderflowOffset(identName, m, beforeLine, depth).orElse {
    if (depth > 15) None
    else {
      val viaParam = {
        val paramIndexOpt = m.parameter.name(identName).index.headOption
        paramIndexOpt.flatMap { paramIndex =>
          (if (totalParameterCount <= adaptiveThreshold) callInCached(m) ++ virtualCallSitesInto(m) ++ virtualDispatchCallSitesInto(m) else callInCached(m)).iterator.flatMap { call =>
            call.argument.l.collectFirst { case e: Expression if e.argumentIndex == paramIndex => e }.flatMap {
              case i: Identifier =>
                resolvesToUnderflowOffsetCrossFn(i.name, call.method, call.lineNumber.getOrElse(Int.MaxValue), depth + 1)
              case _ => None
            }
          }.nextOption()
        }
      }
      lazy val viaReturnValue = {
        val assigns = CapacityResolution.allAssignmentCallsInMethod(m).filter { a =>
          a.argument.l.headOption.exists(t => t.isInstanceOf[Identifier] && t.code == identName) &&
            a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
        }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
        assigns.lastOption.flatMap(_.argument.l.drop(1).headOption).flatMap {
          case callExpr: Call =>
            callExpr.callee.headOption.flatMap { calleeM =>
              calleeM.methodReturn.toReturn.astChildren.l.iterator.collect { case i: Identifier => i }.flatMap { i =>
                resolvesToUnderflowOffsetCrossFn(i.name, calleeM, Int.MaxValue, depth + 1)
              }.nextOption()
            }
          case _ => None
        }
      }
      lazy val viaGlobal = {
        val assigns = CapacityResolution.allAssignmentCallsInMethod(m).filter { a =>
          a.argument.l.headOption.exists(t => t.isInstanceOf[Identifier] && t.code == identName) &&
            a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
        }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
        assigns.lastOption.flatMap(_.argument.l.drop(1).headOption).collect {
          case gi: Identifier if gi.code.startsWith("<global> ") => gi
        }.flatMap { globalIdent =>
          val readerNs = namespacePrefixOpt(m)
          globalWritesByNameType.getOrElse((globalIdent.name, globalIdent.typeFullName), Nil).iterator.flatMap {
            case (writerMethod, writerRhsName, writerLine) =>
              if (namespacePrefixOpt(writerMethod) != readerNs) None
              else resolvesToUnderflowOffsetCrossFn(writerRhsName, writerMethod, writerLine, depth + 1)
          }.nextOption()
        }
      }
      if (totalParameterCount <= adaptiveThreshold) viaParam.orElse(viaReturnValue).orElse(viaGlobal)
      else viaParam.orElse(viaReturnValue)
    }
  }

def copySourceSink =
  cpg.call.name("strcpy", "wcscpy", "strcat", "wcscat").argument(2) ++
    cpg.call.name("memcpy", "memmove", "strncpy", "strncat", "wcsncpy", "wcsncat").argument(2)

def indexReadBaseArrays = readIndexAccessMaterialized.iterator.argument(1)

def emitPointerArith(sinkExpr: Expression): Unit = {
  val sinkCallOpt = sinkExpr.astParent match { case c: Call => Some(c); case _ => None }
  sinkCallOpt.foreach { sinkCall =>
    val sinkLine = sinkCall.lineNumber.getOrElse(Int.MaxValue)
    sinkExpr match {
      case i: Identifier =>
        resolvesToUnderflowOffsetCrossFn(i.name, sinkCall.method, sinkLine).foreach { case (bufName, offset) =>
          emit("high", s"'${i.name}' resolves to '$bufName - $offset' (reading $offset element(s) before the buffer start)", List(sinkExpr))
        }
      case _ => ()
    }
  }
}

try {
  vraDecided.foreach { case (sinkExpr, safe, summary) =>
    if (!safe) emit("high", summary, List(sinkExpr))
  }

  import PointsToQueryApi._
  new PointsToCpgPass(cpg).createAndApply()
  FunctionSummaryCpgPass.run(cpg)
  val discovery = TaintPipeline(adaptiveSource, nonLiteralIndexed).relay(CrossFunctionAddressOf).discover()
  discovery.allFlows.foreach(classifyAndEmit)

  nonLiteralIndexed.foreach {
    case sinkExpr: Expression if !taintedSinkIds.contains(sinkExpr.id()) =>
      val touches = sinkExpr match {
        case i: Identifier => touchesExternalInputSource(i.name, i.method, i.lineNumber.getOrElse(Int.MaxValue))
        case _ => false
      }
      if (touches) {
        val arraySizeOpt = resolveArraySize(sinkExpr)
        val confidence = if (arraySizeOpt.isDefined) "medium" else "low"
        emit(confidence, valueSummary(arraySizeOpt, None) + " (index traces to an external-input call)", List(sinkExpr))
      }
    case _ => ()
  }

  if (totalParameterCount <= adaptiveThreshold) {
    literalIndexed.foreach {
      case sinkExpr: Expression =>
        val size = resolveArraySize(sinkExpr)
        val idx = literalIntValue(sinkExpr)
        val guardedHere = sinkExpr match {
          case i: Identifier => isNegativeIndexGuarded(i.name, i.method, i.lineNumber.getOrElse(Int.MaxValue))
          case _ => false
        }
        (size, idx) match {
          case (Some(_), Some(i)) if i < 0 && !guardedHere && !offsetAbsorbsNegativeIndex(sinkExpr, i) => emit("high", valueSummary(size, idx), List(sinkExpr))
          case _ => ()
        }
      case _ => ()
    }
  }

  if (totalParameterCount <= adaptiveThreshold) {
    copySourceSink.l.foreach(emitPointerArith)
    indexReadBaseArrays.l.foreach(emitPointerArith)
  }

  def decrementTargetName(c: Call): Option[String] =
    if (Set("<operator>.preDecrement", "<operator>.postDecrement").contains(c.name))
      c.argument.l.headOption.collect { case i: Identifier => i.name }
    else None

  def enclosingLoop(n: AstNode): Option[ControlStructure] = {
    var current: AstNode = n
    var steps = 0
    var result: Option[ControlStructure] = None
    while (result.isEmpty && steps < 40) {
      steps += 1
      scala.util.Try(current.astParent).toOption match {
        case Some(cs: ControlStructure) if Set("DO", "WHILE", "FOR").contains(cs.controlStructureType) => result = Some(cs)
        case Some(_: Method) | None => steps = 40
        case Some(parent) => current = parent
      }
    }
    result
  }

  def backwardDerefSitesIn(loop: ControlStructure, varName: String): List[Call] =
    loop.ast.isCall.filter(_.name == "<operator>.indirection").l.filter { ind =>
      !isAssignTarget(ind) && ind.argument.l.headOption.exists {
        case i: Identifier => i.name == varName
        case d: Call if decrementTargetName(d).contains(varName) => true
        case c: Call if c.name == "<operator>.subtraction" || c.name == "<operator>.addition" =>
          c.argument.l.headOption.exists { case i: Identifier => i.name == varName; case _ => false }
        case _ => false
      }
    }

  def loopComparesVar(loop: ControlStructure, varName: String): Boolean = {
    val cmpOps = Set("<operator>.lessThan", "<operator>.lessEqualsThan", "<operator>.greaterThan", "<operator>.greaterEqualsThan")
    loop.ast.isCall.filter(c => cmpOps.contains(c.name)).l
      .exists(_.argument.l.exists { case i: Identifier => i.name == varName; case _ => false })
  }

  cpg.call.l.foreach { decCall =>
    decrementTargetName(decCall).foreach { varName =>
      enclosingLoop(decCall).foreach { loop =>
        val derefSites = backwardDerefSitesIn(loop, varName)
        if (derefSites.nonEmpty && !loopComparesVar(loop, varName)) {
          derefSites.foreach { deref =>
            val sinkLine = deref.lineNumber.getOrElse(Int.MaxValue)
            val question = s"'$varName' is decremented and read-through inside a loop with no lower-bound " +
              s"comparison this checker recognizes anywhere in the loop - is '$varName' provably non-negative " +
              s"at this read, given everything in this function?"
            emitOracleGated("medium", s"'$varName' is decremented and read-through inside a loop with no lower-bound comparison found anywhere in the loop", List(deref), recordOverreadAmbiguous(sinkLine, varName, deref.method, question))
          }
        }
      }
    }
  }

  nonLiteralIndexed.foreach { sinkExpr =>
    subtractionIndexOperands(sinkExpr).foreach { case (x, n) =>
      if (!isProvenSafeSubtraction(x, n) && !isGuardedAgainstSubtractionUnderflow(x, n, sinkExpr.method, sinkExpr.lineNumber.getOrElse(Int.MaxValue)) &&
          !isDisjunctiveZeroGuarded(x, n, sinkExpr)) {
        val sinkLine = sinkExpr.lineNumber.getOrElse(Int.MaxValue)
        val question = s"Index '${sinkExpr.code}' subtracts a literal from a value with no proven lower bound " +
          s"and no guard this checker recognizes - is this index provably non-negative here, given everything " +
          s"in this function?"
        emitOracleGated("medium", s"index '${sinkExpr.code}' subtracts a literal from a value with no proven lower bound and no guard found", List(sinkExpr), recordOverreadAmbiguous(sinkLine, sinkExpr.code.take(80), sinkExpr.method, question))
      }
    }
  }
} finally {
  emitter.close()
  LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
}
