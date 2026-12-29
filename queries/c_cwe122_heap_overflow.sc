// CWE-122: heap-based buffer overflow.
import io.shiftleft.codepropertygraph.generated.nodes.{Call, ControlStructure, Expression, Identifier, Literal, Method}

import CapacityResolution.{adaptiveThreshold => _, totalParameterCount => _, *}
import CheckerCommon.{esc => _, *}

import ValueRangeQueryApi._
new ValueRangeCpgPass(cpg).createAndApply()
import InterproceduralVRAQueryApi._
InterproceduralVRA.run(cpg)
import CheckerDSL._

def vraTrustedIndex(sinkExpr: Expression): Option[Int] = {
  def fromPoint(i: Interval): Option[Int] = i match {
    case Range(Finite(lo), Finite(hi)) if lo == hi => Some(lo.toInt)
    case _ => None
  }
  fromPoint(sinkExpr.valueRange).orElse(sinkExpr.valueRangeCrossFnClosed.flatMap(fromPoint))
}
def vraAnyIndex(sinkExpr: Expression): Option[Int] = vraTrustedIndex(sinkExpr).orElse {
  sinkExpr.valueRangeCrossFn match {
    case Range(Finite(lo), Finite(hi)) if lo == hi => Some(lo.toInt)
    case _ => None
  }
}

def requiresNulTerminatorByte(sinkExpr: Expression): Boolean = sinkExpr.astParent match {
  case c: Call => Set("strcpy", "wcscpy", "strcat", "wcscat", "strncat", "wcsncat").contains(c.name)
  case _ => false
}

lazy val globalCapacityWrites: Map[(String, String), Int] = cpg.call.filter(_.name == "<operator>.assignment").l.flatMap { a =>
  val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }
  val rhsIdentOpt = a.argument.l.drop(1).headOption.collect { case i: Identifier => i }
  (lhsGlobalOpt, rhsIdentOpt) match {
    case (Some(g), Some(rhsIdent)) =>
      declaredCapacityCrossFn(rhsIdent.name, a.method, a.lineNumber.getOrElse(Int.MaxValue)).map(cap => ((g.name, g.typeFullName), cap))
    case _ => None
  }
}.toMap

def globalRelayedCapacity(identName: String, m: Method, beforeLine: Int): Option[Int] =
  m.ast.isCall.filter(_.name == "<operator>.assignment").l
    .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false })
    .filter(_.lineNumber.getOrElse(Int.MaxValue) < beforeLine)
    .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    .lastOption
    .flatMap(_.argument.l.drop(1).headOption)
    .collect { case gi: Identifier if gi.code.startsWith("<global> ") => gi }
    .flatMap(gi => globalCapacityWrites.get((gi.name, gi.typeFullName)))

def resolveValueRange(sinkExpr: Expression): (Option[Int], Option[Int], Option[Method]) = {
  val sinkCallOpt: Option[Call] = sinkExpr.astParent match {
    case c: Call => Some(c)
    case _ => None
  }
  sinkCallOpt match {
    case Some(sinkCall) =>
      val sinkLine = sinkCall.lineNumber.getOrElse(Int.MaxValue)
      val args = sinkCall.argument.l
      val destOpt = args.headOption.collect { case i: Identifier => i.name }
      val rawDestCap = destOpt.flatMap(n => declaredCapacityCrossFn(n, sinkCall.method, sinkLine))
        .orElse(destOpt.flatMap(n => globalRelayedCapacity(n, sinkCall.method, sinkLine)))

      val isLengthDrivenSink = List("strncpy", "strncat", "wcsncpy", "wcsncat", "memcpy", "memmove", "snprintf", "_snprintf", "vsnprintf", "_vsnprintf", "swprintf", "_snwprintf", "vswprintf", "_vswprintf").contains(sinkCall.name)
      val byteBasedDestCap = if (isLengthDrivenSink) args.headOption.flatMap(sizeofLocalArray) else None
      val fieldDestCap = if (isLengthDrivenSink) args.headOption.flatMap(fieldAccessDestCap(_, sinkCall.method)) else None
      val elementBasedDestCap = if (isLengthDrivenSink) {
        for {
          n <- destOpt
          elemSize <- elementTypeByteSize(n, sinkCall.method)
          rawCap <- rawDestCap
        } yield rawCap * elemSize
      } else None
      val destCap =
        if (isLengthDrivenSink)
          rawDestCap.filter(_ => destOpt.exists(n => isOneByteElementArray(n, sinkCall.method) || isMallocOrAllocaDerived(n, sinkCall.method))).orElse(byteBasedDestCap).orElse(fieldDestCap).orElse(elementBasedDestCap)
        else rawDestCap
      val isWideCharLengthArg = List("wcsncpy", "wcsncat", "swprintf", "_snwprintf", "vswprintf", "_vswprintf").contains(sinkCall.name)
      val writeLen =
        if (isLengthDrivenSink) literalIntValue(sinkExpr).map(n => if (isWideCharLengthArg) n * 4 else n)
        else sinkExpr match {
          case i: Identifier =>
            val isWideCharUnboundedCopy = List("wcscpy", "wcscat").contains(sinkCall.name)
            val destIsByteValued = destOpt.exists(n => isMallocOrAllocaDerived(n, sinkCall.method))
            resolveStrlenOfBuffer(i.name, sinkCall.method, sinkLine)
              .map(n => if (isWideCharUnboundedCopy && destIsByteValued) n * 4 else n)
              .orElse(declaredCapacity(i.name, sinkCall.method, sinkLine))
              .orElse(declaredCapacityCrossFn(i.name, sinkCall.method, sinkLine))
          case _ => None
        }
      (destCap, writeLen, Some(sinkCall.method))
    case None => (None, None, None)
  }
}

def valueSummary(destCapOpt: Option[Int], writeLenOpt: Option[Int]): String = {
  val destStr = destCapOpt.map(v => s"$v bytes (resolved)").getOrElse("could not be resolved to a compile-time constant")
  val lenStr = writeLenOpt.map(v => s"$v bytes (resolved)").getOrElse("could not be resolved to a compile-time constant")
  s"destination capacity: $destStr; write length: $lenStr"
}

def valueFacts(destCapOpt: Option[Int], writeLenOpt: Option[Int]): Map[String, String] = Map(
  "destination_capacity" -> destCapOpt.map(v => s"$v bytes (resolved)").getOrElse("unresolved"),
  "write_length" -> writeLenOpt.map(v => s"$v bytes (resolved)").getOrElse("unresolved")
)

def unboundedCopySink = cpg.call.name("strcpy", "wcscpy", "strcat", "wcscat").argument(2)
def lengthDrivenSink = cpg.call.name("strncpy", "strncat", "wcsncpy", "wcsncat", "memcpy", "memmove").argument(3)
def snprintfSink = cpg.call.name("snprintf", "_snprintf", "vsnprintf", "_vsnprintf", "swprintf", "_snwprintf", "vswprintf", "_vswprintf").argument(2)
def sink = unboundedCopySink ++ lengthDrivenSink ++ snprintfSink
lazy val sinkMaterialized: List[Expression] = sink.l

def indexWriteSink = cpg.call.filter(_.name == "<operator>.indirectIndexAccess").filter(isAssignTarget)
def indexSink = indexWriteSink.argument(2)
lazy val indexSinkMaterialized: List[Expression] = indexSink.l

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def recordOverflowAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "overflow_safety", question)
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

def emit(confidence: String, summary: String, sinkMethodOpt: Option[Method], elems: List[Expression], facts: Map[String, String] = Map.empty): Unit = {
  val conf = if (confidence == "high") High else Medium
  val lastIdx = elems.size - 1
  val flow = elems.zipWithIndex.map { case (e, idx) =>
    if (idx == lastIdx) sinkMethodOpt match {
      case Some(m) => FlowStep.ofWidened(e, m)
      case None => FlowStep.of(e)
    } else FlowStep.of(e)
  }
  emitter.emit(conf, flow, Some(summary), facts)
}
def emitOracleGated(confidence: String, summary: String, sinkMethodOpt: Option[Method], elems: List[Expression], facts: Map[String, String], oracleKey: (String, Int)): Unit = {
  val conf = if (confidence == "high") High else Medium
  val lastIdx = elems.size - 1
  val flow = elems.zipWithIndex.map { case (e, idx) =>
    if (idx == lastIdx) sinkMethodOpt match {
      case Some(m) => FlowStep.ofWidened(e, m)
      case None => FlowStep.of(e)
    } else FlowStep.of(e)
  }
  emitter.emitOracleGated(conf, flow, Some(summary), facts, oracleKey)
}

def isPointerTyped(identName: String, m: Method): Boolean =
  m.local.name(identName).typeFullName.l.headOption.exists(_.trim.endsWith("*")) ||
    m.parameter.name(identName).typeFullName.l.headOption.exists(_.trim.endsWith("*"))

val allocatorNamesForSizeofPointer = Set(
  "malloc", "OPENSSL_malloc", "OPENSSL_zalloc", "CRYPTO_malloc", "app_malloc",
  "OPENSSL_secure_malloc", "OPENSSL_secure_zalloc", "CRYPTO_secure_malloc",
  "calloc", "OPENSSL_calloc"
)
def emitSizeofPointerOverflow(assign: Call): Unit = {
  val targetOpt = assign.argument.l.headOption.collect { case i: Identifier => i }
  val rhsOpt = assign.argument.l.drop(1).headOption.map(unwrapCast)
  (targetOpt, rhsOpt) match {
    case (Some(target), Some(mallocCall: Call)) if allocatorNamesForSizeofPointer.contains(mallocCall.name) =>
      val sizeofArgOpt = mallocCall.argument.l.headOption.collect {
        case szCall: Call if szCall.name == "<operator>.sizeOf" => szCall.argument.l.headOption
      }.flatten
      val sizeofMeasuresTarget = sizeofArgOpt.exists {
        case i: Identifier => i.name == target.name
        case _ => false
      }
      if (sizeofMeasuresTarget && isPointerTyped(target.name, assign.method))
        emit("high", s"sizeof('${target.name}') measures the POINTER's own size, not the pointee type it's allocated to hold (CWE-467)", Some(assign.method), List(assign))
    case _ => ()
  }
}

def emitPlacementNewOverflow(newCall: Call): Unit = {
  val placementPtrOpt = newCall.argument(2) match { case i: Identifier => Some(i); case _ => None }
  val constructedTypeOpt = newCall.ast.isIdentifier.l.find(_.name.startsWith("<tmp>")).map(_.typeFullName)
  for {
    ptr <- placementPtrOpt
    destCap <- placementNewDestCapacity(ptr.name, newCall.method, newCall.lineNumber.getOrElse(Int.MaxValue))
    className <- constructedTypeOpt
    requiredSize <- structMemberByteSize(className)
    if requiredSize > destCap
  } emit("high", s"placement new constructs a $requiredSize-byte '$className' into a $destCap-byte buffer", Some(newCall.method), List(newCall))
}

val narrowIntTypes = Set(
  "int", "unsigned int", "signed int", "uint32_t", "int32_t", "u_int32_t", "u32",
  "short", "unsigned short", "short int", "uint16_t", "int16_t", "u16",
  "char", "unsigned char", "signed char", "uint8_t", "int8_t", "u8"
)
val wideIntTypes = Set(
  "size_t", "ssize_t", "uint64_t", "int64_t", "unsigned long", "long unsigned int",
  "long", "signed long", "long int", "unsigned long long", "long long", "long long int",
  "off_t", "ptrdiff_t", "u_int64_t", "u64"
)
def effectiveOperandWidth(e: Expression): Option[String] = e match {
  case c: Call if c.name == "<operator>.cast" =>
    val t = c.typeFullName.trim
    if (wideIntTypes.contains(t)) Some("wide") else if (narrowIntTypes.contains(t)) Some("narrow") else None
  case c: Call if c.name == "<operator>.sizeOf" => Some("wide")
  case i: Identifier =>
    val t = i.typeFullName.trim
    if (wideIntTypes.contains(t)) Some("wide") else if (narrowIntTypes.contains(t)) Some("narrow") else None
  case _ => None
}

def isPossiblyOverflowingMultiplication(mult: Call): Boolean =
  literalIntValue(mult).isEmpty && {
    val args = mult.argument.l
    args.size == 2 && {
      val widths = args.map(effectiveOperandWidth)
      widths.exists(_.contains("narrow")) && !widths.exists(_.contains("wide"))
    }
  }

def multiplicationsFeedingInto(e: Expression, beforeLine: Int, depth: Int = 0): List[Call] =
  if (depth > 4) Nil
  else e match {
    case c: Call if c.name == "<operator>.multiplication" =>
      val self = if (isPossiblyOverflowingMultiplication(c)) List(c) else Nil
      self ++ c.argument.l.flatMap(a => multiplicationsFeedingInto(a, beforeLine, depth + 1))
    case c: Call if c.name == "<operator>.addition" || c.name == "<operator>.subtraction" =>
      c.argument.l.flatMap(a => multiplicationsFeedingInto(a, beforeLine, depth + 1))
    case c: Call if c.name == "<operator>.cast" && c.argument.l.size == 2 =>
      multiplicationsFeedingInto(c.argument(2), beforeLine, depth + 1)
    case i: Identifier =>
      val m = i.method
      val assigns = m.ast.isCall.name("<operator>.assignment").l.filter { a =>
        a.argument.l.headOption.exists { case t: Identifier => t.name == i.name; case _ => false } &&
          a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
      }
      assigns.sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption.toList.flatMap { a =>
        multiplicationsFeedingInto(a.argument(2), a.lineNumber.getOrElse(beforeLine), depth + 1)
      }
    case _ => Nil
  }

val overflowGuardOps = Set(
  "<operator>.lessThan", "<operator>.lessEqualsThan",
  "<operator>.greaterThan", "<operator>.greaterEqualsThan"
)
def isGuardedAgainstOverflow(mult: Call): Boolean = {
  val m = mult.method
  val sinkLine = mult.lineNumber.getOrElse(Int.MinValue)
  val operandNames = mult.argument.l.collect { case i: Identifier => i.name }.toSet
  operandNames.nonEmpty && m.ast.isCall.name(overflowGuardOps.toSeq: _*).l.exists { g =>
    g.lineNumber.getOrElse(Int.MaxValue) < sinkLine &&
      g.argument.l.exists { case i: Identifier => operandNames.contains(i.name); case _ => false }
  }
}

val allocatorSizeArgPositions: Map[String, List[Int]] = Map(
  "malloc" -> List(1), "OPENSSL_malloc" -> List(1), "OPENSSL_zalloc" -> List(1),
  "CRYPTO_malloc" -> List(1), "app_malloc" -> List(1),
  "OPENSSL_secure_malloc" -> List(1), "OPENSSL_secure_zalloc" -> List(1), "CRYPTO_secure_malloc" -> List(1),
  "av_malloc" -> List(1), "av_mallocz" -> List(1), "av_memdup" -> List(1),
  "zmalloc" -> List(1), "gdMalloc" -> List(1),
  "calloc" -> List(1, 2), "OPENSSL_calloc" -> List(1, 2), "av_calloc" -> List(1, 2),
  "zcalloc" -> List(1, 2), "gdCalloc" -> List(1, 2),
  "realloc" -> List(2), "OPENSSL_realloc" -> List(2), "OPENSSL_clear_realloc" -> List(2), "av_realloc" -> List(2),
  "av_realloc_array" -> List(1, 2), "av_malloc_array" -> List(1, 2),
  "zrealloc" -> List(2), "gdRealloc" -> List(2)
)

def emitAllocSizeOverflow(alloc: Call): Unit = {
  val positions = allocatorSizeArgPositions.getOrElse(alloc.name, Nil)
  val hits = positions.flatMap(p => scala.util.Try(alloc.argument(p)).toOption).distinct
    .flatMap(argExpr => multiplicationsFeedingInto(argExpr, alloc.lineNumber.getOrElse(Int.MaxValue)))
    .distinctBy(_.id())
  hits.filterNot(isGuardedAgainstOverflow).headOption.foreach { mult =>
    val summary = s"allocation size '${mult.code}' is computed via a multiplication with a narrow-typed operand and no widening cast - can overflow and produce an undersized allocation for ${alloc.name}()"
    val sinkLine = mult.lineNumber.getOrElse(Int.MaxValue)
    val question = s"The allocation size expression `${mult.code}` here is computed via a multiplication with a " +
      s"narrow-typed operand and no widening cast, and this checker's own structural check found no guard " +
      s"against overflow - is this multiplication provably safe from integer overflow here, given everything in " +
      s"this function?"
    emitOracleGated("medium", summary, Some(alloc.method), List(mult, alloc), Map.empty, recordOverflowAmbiguous(sinkLine, mult.code.take(80), mult.method, question))
  }
}

var taintedSinkIds: Set[Long] = Set.empty

def classifyAndEmit(f: io.joern.dataflowengineoss.language.Path): Unit = {
  val elems = f.elements.l
  elems.last match {
    case sinkExpr: Expression =>
      taintedSinkIds = taintedSinkIds + sinkExpr.id()
      if (isProvablySafeUnboundedCopy(sinkExpr)) ()
      else if (isProvablySafeSnprintfSizeof(sinkExpr)) ()
      else {
        val (destCap, writeLen, sinkMethod) = resolveValueRange(sinkExpr)
        val summary = valueSummary(destCap, writeLen)
        val exprElems = elems.collect { case e: Expression => e }
        val isLengthDrivenSinkHere = sinkExpr.astParent match {
          case sinkCall: Call if List("strncpy", "strncat", "memcpy", "memmove").contains(sinkCall.name) => Some(sinkCall)
          case _ => None
        }
        val boundedByParamCheck = destCap.isEmpty && isLengthDrivenSinkHere.exists { sinkCall =>
          sinkExpr match {
            case lenIdent: Identifier => isBoundedByParameterCheck(lenIdent.name, sinkCall.method, sinkCall.lineNumber.getOrElse(Int.MaxValue))
            case _ => false
          }
        }
        val isSnprintfSinkHere = sinkExpr.astParent match {
          case sinkCall: Call if List("snprintf", "_snprintf", "vsnprintf", "_vsnprintf",
            "swprintf", "_snwprintf", "vswprintf", "_vswprintf").contains(sinkCall.name) => Some(sinkCall)
          case _ => None
        }
        val allocationMatchesLength = destCap.isEmpty && (isLengthDrivenSinkHere ++ isSnprintfSinkHere).exists { sinkCall =>
          sinkCall.argument.l.headOption.exists { destArg =>
            allocationSizeMatchesText(destArg.code, sinkExpr.code, sinkCall.method, sinkCall.lineNumber.getOrElse(Int.MaxValue))
          }
        }
        val sizeofMatchesDest = destCap.isEmpty && isLengthDrivenSinkHere.exists { sinkCall =>
          sinkCall.argument.l.headOption.exists { destArg =>
            sizeofMatchesDestType(destArg, sinkExpr)
          }
        }
        val needsNulByte = requiresNulTerminatorByte(sinkExpr)
        evidenceGate(destCap, writeLen)(
          unsafe = (d: Int, w: Int) => w > d || (needsNulByte && w == d),
          safeGuard = boundedByParamCheck || allocationMatchesLength || sizeofMatchesDest || validatedViaCallee(sinkExpr)
        ) match {
          case High => emit("high", summary, sinkMethod, exprElems, valueFacts(destCap, writeLen))
          case Medium =>
            sinkExpr match {
              case idx: Identifier =>
                val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
                val question = s"The write-length/size expression `${idx.name}` here reaches a buffer-write-family " +
                  s"call (memcpy/strncpy/snprintf-family) whose destination capacity is " +
                  s"${destCap.map(d => s"resolved to $d bytes").getOrElse("unresolved")} and whose own length " +
                  s"${if (writeLen.isDefined) "also resolves to a literal, but not provably safe by this " +
                    s"checker's own structural comparison," else "does not resolve to a literal"} - is this " +
                  s"specific write provably within the destination's capacity, given everything in this function?"
                emitOracleGated("medium", summary, sinkMethod, exprElems, valueFacts(destCap, writeLen), recordOverflowAmbiguous(sinkLine, idx.name, idx.method, question))
              case _ => emit("medium", summary, sinkMethod, exprElems, valueFacts(destCap, writeLen))
            }
          case Suppressed => ()
        }
      }
    case _ => ()
  }
}

def isIndexBoundedByLessThanCheck(indexVarName: String, m: Method, sinkLine: Int, arraySizeOpt: Option[Int]): Boolean = {
  val lessThanOps = Set("<operator>.lessThan")
  val lessEqOps = Set("<operator>.lessEqualsThan")
  val greaterThanOps = Set("<operator>.greaterThan")
  val greaterEqOps = Set("<operator>.greaterEqualsThan")
  val allOps = lessThanOps ++ lessEqOps ++ greaterThanOps ++ greaterEqOps
  m.ast.isCall.name(allOps.toSeq: _*).l.exists { g =>
    val gLine = g.lineNumber.getOrElse(Int.MaxValue)
    val args = g.argument.l
    if (args.size != 2) false
    else {
      val (isIndexLeftSide, boundExprOpt, inclusive) =
        if (lessThanOps.contains(g.name) && matchesIdent(args(0), indexVarName)) (true, Some(args(1)), false)
        else if (lessEqOps.contains(g.name) && matchesIdent(args(0), indexVarName)) (true, Some(args(1)), true)
        else if (greaterThanOps.contains(g.name) && matchesIdent(args(1), indexVarName)) (true, Some(args(0)), false)
        else if (greaterEqOps.contains(g.name) && matchesIdent(args(1), indexVarName)) (true, Some(args(0)), true)
        else (false, None, false)
      val boundIsSafe = (boundExprOpt.flatMap(literalIntValue), arraySizeOpt) match {
        case (Some(bound), Some(cap)) => if (inclusive) bound < cap else bound <= cap
        case _ => false
      }
      isIndexLeftSide && gLine < sinkLine && boundIsSafe && !indexReassignedBetween(m, indexVarName, gLine, sinkLine)
    }
  }
}
def loopBoundExceedsCapacity(indexVarName: String, m: Method, sinkLine: Int, arraySizeOpt: Option[Int]): Boolean = {
  val lessThanOps = Set("<operator>.lessThan")
  val lessEqOps = Set("<operator>.lessEqualsThan")
  val greaterThanOps = Set("<operator>.greaterThan")
  val greaterEqOps = Set("<operator>.greaterEqualsThan")
  val allOps = lessThanOps ++ lessEqOps ++ greaterThanOps ++ greaterEqOps
  m.ast.isCall.name(allOps.toSeq: _*).l.exists { g =>
    val gLine = g.lineNumber.getOrElse(Int.MaxValue)
    val args = g.argument.l
    if (args.size != 2) false
    else {
      val (isIndexLeftSide, boundExprOpt, inclusive) =
        if (lessThanOps.contains(g.name) && matchesIdent(args(0), indexVarName)) (true, Some(args(1)), false)
        else if (lessEqOps.contains(g.name) && matchesIdent(args(0), indexVarName)) (true, Some(args(1)), true)
        else if (greaterThanOps.contains(g.name) && matchesIdent(args(1), indexVarName)) (true, Some(args(0)), false)
        else if (greaterEqOps.contains(g.name) && matchesIdent(args(1), indexVarName)) (true, Some(args(0)), true)
        else (false, None, false)
      val boundExceedsCap = (boundExprOpt.flatMap(literalIntValue), arraySizeOpt) match {
        case (Some(bound), Some(cap)) => if (inclusive) bound >= cap else bound > cap
        case _ => false
      }
      isIndexLeftSide && gLine <= sinkLine && boundExceedsCap && !indexReassignedBetween(m, indexVarName, gLine, sinkLine)
    }
  }
}

var taintedIndexSinkIds: Set[Long] = Set.empty

def valueSummaryIndex(arraySizeOpt: Option[Int], indexOpt: Option[Int]): String = {
  val sizeStr = arraySizeOpt.map(v => s"$v elements (resolved)").getOrElse("could not be resolved to a compile-time constant")
  val idxStr = indexOpt.map(v => s"$v (resolved)").getOrElse("could not be resolved to a compile-time constant")
  s"array size: $sizeStr; index: $idxStr"
}

def classifyAndEmitIndexWrite(f: io.joern.dataflowengineoss.language.Path): Unit = {
  val elems = f.elements.l
  elems.last match {
    case sinkExpr: Expression =>
      taintedIndexSinkIds = taintedIndexSinkIds + sinkExpr.id()
      val arrOpt = sinkExpr.astParent match {
        case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
          iac.argument(1) match { case i: Identifier => Some(i.name); case _ => None }
        case _ => None
      }
      val sinkLine = sinkExpr.lineNumber.getOrElse(Int.MaxValue)
      val arraySizeOpt = arrOpt.flatMap(n => declaredElementCapacity(n, sinkExpr.method, sinkLine))
      val trustedIndexOpt = literalIntValue(sinkExpr).orElse(vraTrustedIndex(sinkExpr))
      val indexOpt = trustedIndexOpt.orElse(vraAnyIndex(sinkExpr))
      val summary = valueSummaryIndex(arraySizeOpt, indexOpt)
      val exprElems = elems.collect { case e: Expression => e }
      val idxIdentOpt = sinkExpr match { case i: Identifier => Some(i.name); case _ => None }
      val guarded = idxIdentOpt.exists(n => isIndexBoundedByLessThanCheck(n, sinkExpr.method, sinkLine, arraySizeOpt))
      (arraySizeOpt, indexOpt) match {
        case (Some(size), Some(idx)) if idx >= size => emit("high", summary, Some(sinkExpr.method), exprElems)
        case (Some(size), Some(idx)) if trustedIndexOpt.contains(idx) && idx >= 0 && idx < size => ()
        case _ if guarded || validatedViaCallee(sinkExpr) => ()
        case (None, None) => ()
        case _ =>
          sinkExpr match {
            case idx: Identifier =>
              val question = s"The array write index `${idx.name}` here indexes an array whose capacity is " +
                s"${arraySizeOpt.map(s => s"resolved to $s elements").getOrElse("unresolved")}, and the index " +
                s"itself ${if (indexOpt.isDefined) "also resolves to a value, but isn't provably in-bounds by " +
                  s"this checker's own structural check," else "does not resolve to a value"} - is this specific " +
                s"write provably within bounds here, given everything in this function?"
              emitOracleGated("medium", summary, Some(sinkExpr.method), exprElems, Map.empty, recordOverflowAmbiguous(sinkLine, idx.name, idx.method, question))
            case _ => emit("medium", summary, Some(sinkExpr.method), exprElems)
          }
      }
    case _ => ()
  }
}

val siblingCapacitySuffixes = List("_max", "_cap", "_capacity", "_size")
val siblingCapacityPrefixes = List("max_", "cap_")
val siblingGuardOps = Set("<operator>.lessThan", "<operator>.lessEqualsThan", "<operator>.greaterThan", "<operator>.greaterEqualsThan")

def capacityNameCandidates(field: String): Set[String] =
  siblingCapacitySuffixes.map(field + _).toSet ++ siblingCapacityPrefixes.map(_ + field).toSet

val fieldAccessNames = Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess")

def fieldValueTypeName(e: Option[Expression]): Option[String] = e match {
  case Some(i: Identifier) => Some(i.typeFullName)
  case Some(c: Call) if fieldAccessNames.contains(c.name) && c.typeFullName != "ANY" => Some(c.typeFullName)
  case Some(c: Call) if fieldAccessNames.contains(c.name) =>
    val fld = c.argument.l.drop(1).headOption.map(_.code)
    fieldValueTypeName(c.argument.l.headOption).flatMap(resolveStructTypeDecl).flatMap { d =>
      fld.flatMap(f => d.member.l.find(_.name == f))
    }.map(_.typeFullName)
  case _ => None
}

def emitSiblingCapacityCopy(c: Call): Unit = {
  c.argument.l.find(_.argumentIndex == 1) match {
    case Some(add: Call) if add.name == "<operator>.addition" =>
      (add.argument.l.find(_.argumentIndex == 1), add.argument.l.find(_.argumentIndex == 2)) match {
        case (Some(fa: Call), Some(off)) if fieldAccessNames.contains(fa.name) && literalIntValue(off).isEmpty =>
          val field = fa.argument.l.drop(1).headOption.map(_.code).getOrElse("")
          val baseType = fieldValueTypeName(fa.argument.l.headOption)
          resolveStructTypeDecl(baseType.getOrElse("")).foreach { decl =>
            val members = decl.member.name.l.toSet
            capacityNameCandidates(field).intersect(members).headOption.foreach { capName =>
              val offName = off match { case i: Identifier => Some(i.name); case _ => None }
              val guarded = offName.exists { on =>
                c.method.ast.isCall.l.exists { cmp =>
                  siblingGuardOps.contains(cmp.name) && cmp.argument.l.exists {
                    case i: Identifier => i.name == on
                    case _ => false
                  } && cmp.argument.l.exists(_.code.split("\\W+").contains(capName))
                }
              }
              if (!guarded) {
                val sinkLine = c.lineNumber.getOrElse(Int.MaxValue)
                val offDesc = offName.getOrElse(off.code)
                val question = s"A copy here writes into field '$field' at offset '$offDesc', and this " +
                  s"checker's own structural check found no comparison of that offset against the sibling " +
                  s"capacity field '$capName' - is this copy provably within '$capName`'s bounds here, given " +
                  s"everything in this function?"
                emitOracleGated("medium", s"copy into '$field' at offset '${offName.getOrElse(off.code)}' with no check against sibling capacity '$capName'", Some(c.method), List(c), Map.empty, recordOverflowAmbiguous(sinkLine, offName.getOrElse(s"off@$sinkLine"), c.method, question))
              }
            }
          }
        case _ => ()
      }
    case _ => ()
  }
}

import scala.util.Try
import io.shiftleft.codepropertygraph.generated.nodes.AstNode

def astParentOf(n: AstNode): Option[AstNode] = Try(n.astParent.asInstanceOf[AstNode]).toOption.flatMap(Option(_))

def ancestorsOf(n: AstNode): List[AstNode] = {
  val buf = scala.collection.mutable.ListBuffer[AstNode]()
  var p = astParentOf(n)
  while (p.isDefined && buf.size < 64) { buf += p.get; p = astParentOf(p.get) }
  buf.toList
}

def isConstOverride(rhs: Expression): Boolean = rhs match {
  case _: Literal => true
  case i: Identifier => i.name == "TRUE" || i.name == "FALSE"
  case c: Call => c.name == "TRUE" || c.name == "FALSE"
  case _ => false
}

def ifConditionOf(cs: ControlStructure): Option[AstNode] = cs.astChildren.l.sortBy(_.order).headOption

def emitDeadOverrideAcrossYield(w: Call): Unit = {
  (w.argument.l.headOption, w.argument.l.drop(1).headOption) match {
    case (Some(l: Identifier), Some(rhs)) if isConstOverride(rhs.asInstanceOf[Expression]) && w.method.local.nameExact(l.name).nonEmpty =>
      val wLine = w.lineNumber.getOrElse(-1)
      val anc = ancestorsOf(w)
      val ancIds = anc.map(_.id).toSet
      val yieldRetOpt = w.method.ast.isReturn.l.find { r =>
        r.lineNumber.getOrElse(-1) > wLine && astParentOf(r).exists(p => ancIds.contains(p.id))
      }
      val guardOpt = anc.collectFirst { case cs: ControlStructure if cs.controlStructureType == "IF" => cs }
      val condVars: Set[String] = guardOpt.flatMap(ifConditionOf).map { cond =>
        if (cond.ast.isCall.name("<operator>.greaterThan|<operator>.greaterEqualsThan|<operator>.lessThan|<operator>.lessEqualsThan").nonEmpty)
          cond.ast.isIdentifier.name.l.toSet - l.name
        else Set.empty[String]
      }.getOrElse(Set.empty[String])
      yieldRetOpt.foreach { ret =>
        val retLine = ret.lineNumber.getOrElse(-1)
        if (condVars.nonEmpty) {
          w.method.ast.isIdentifier.name(l.name).l.filter(_.lineNumber.getOrElse(-1) > retLine).foreach { rd =>
            val rdAnc = ancestorsOf(rd)
            rdAnc.collect { case cs: ControlStructure if cs.controlStructureType == "IF" => cs }.foreach { cs =>
              val readInCond = ifConditionOf(cs).exists(_.ast.isIdentifier.id.l.contains(rd.id))
              if (readInCond) {
                cs.ast.isCall.name("memcpy", "memmove").l.foreach { sink =>
                  val sinkVars = sink.argument.l.flatMap(_.ast.isIdentifier.name.l).toSet
                  if ((sinkVars intersect condVars).nonEmpty)
                    emit("high", s"override of '${l.name}' at line $wLine is dead: the block returns at line $retLine, so the read at line ${rd.lineNumber.getOrElse(-1)} sees the recomputed value and the copy of '${(sinkVars intersect condVars).head}' is unguarded", Some(w.method), List(sink))
                }
              }
            }
          }
        }
      }
    case _ => ()
  }
}

try {
  cpg.call.filter(_.name == "<operator>.assignment").l.foreach(emitSizeofPointerOverflow)

  import PointsToQueryApi._
  new PointsToCpgPass(cpg).createAndApply()
  FunctionSummaryCpgPass.run(cpg)

  val mainDiscovery = TaintPipeline(adaptiveSource, sinkMaterialized).discover()
  mainDiscovery.allFlows.foreach(classifyAndEmit)

  val indexDiscovery = TaintPipeline(adaptiveSource, indexSinkMaterialized).relay(CrossFunctionAddressOf).discover()
  indexDiscovery.allFlows.foreach(classifyAndEmitIndexWrite)

  if (totalParameterCount <= adaptiveThreshold) {
  sinkMaterialized.foreach {
    case sinkExpr: Expression if !taintedSinkIds.contains(sinkExpr.id()) && !isProvablySafeUnboundedCopy(sinkExpr) =>
      val (destCap, writeLen, sinkMethod) = resolveValueRange(sinkExpr)
      (destCap, writeLen) match {
        case (Some(d), Some(w)) if w > d || (requiresNulTerminatorByte(sinkExpr) && w == d) =>
          emit("high", valueSummary(destCap, writeLen), sinkMethod, List(sinkExpr))
        case _ => ()
      }
    case _ => ()
  }

  indexSinkMaterialized.foreach {
    case sinkExpr: Expression if !taintedIndexSinkIds.contains(sinkExpr.id()) =>
      val arrOpt = sinkExpr.astParent match {
        case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
          iac.argument(1) match { case i: Identifier => Some(i.name); case _ => None }
        case _ => None
      }
      val sinkLine = sinkExpr.lineNumber.getOrElse(Int.MaxValue)
      val arraySizeOpt = arrOpt.flatMap(n => declaredElementCapacity(n, sinkExpr.method, sinkLine))
      val indexOpt = literalIntValue(sinkExpr).orElse(vraAnyIndex(sinkExpr))
      val idxIdentOptForGuard = sinkExpr match { case i: Identifier => Some(i.name); case _ => None }
      val guardedHere = idxIdentOptForGuard.exists(n => isIndexBoundedByLessThanCheck(n, sinkExpr.method, sinkLine, arraySizeOpt))
      (arraySizeOpt, indexOpt) match {
        case (Some(size), Some(idx)) if idx >= size && !guardedHere =>
          emit("high", valueSummaryIndex(arraySizeOpt, indexOpt), Some(sinkExpr.method), List(sinkExpr))
        case (Some(_), None) =>
          val idxIdentOpt = sinkExpr match { case i: Identifier => Some(i.name); case _ => None }
          if (idxIdentOpt.exists(n => loopBoundExceedsCapacity(n, sinkExpr.method, sinkLine, arraySizeOpt)))
            emit("high", valueSummaryIndex(arraySizeOpt, None) + " (loop bound exceeds capacity)", Some(sinkExpr.method), List(sinkExpr))
          else if (idxIdentOpt.exists(n => touchesExternalInputSource(n, sinkExpr.method, sinkLine))) {
            idxIdentOpt.foreach { n =>
              val question = s"The array write index `$n` here traces to an external-input call (this checker's " +
                s"own taint-independent fallback), indexing an array whose capacity is resolved to " +
                s"${arraySizeOpt.getOrElse("?")} elements, with a loop bound this checker's own structural check " +
                s"could not prove exceeds that capacity - is this specific write provably within bounds here, " +
                s"given everything in this function?"
              emitOracleGated("medium", valueSummaryIndex(arraySizeOpt, None) + " (index traces to an external-input call)", Some(sinkExpr.method), List(sinkExpr), Map.empty, recordOverflowAmbiguous(sinkLine, n, sinkExpr.method, question))
            }
          }
        case _ => ()
      }
    case _ => ()
  }
  }

  cpg.call.filter(_.name == "<operator>.new").l.filter(_.argument.l.size >= 2).foreach(emitPlacementNewOverflow)

  cpg.call.filter(c => allocatorSizeArgPositions.contains(c.name)).l.foreach(emitAllocSizeOverflow)

  cpg.call.name("memcpy", "memmove").l.foreach(emitSiblingCapacityCopy)

  cpg.call.name("<operator>.assignment").l.foreach(emitDeadOverrideAcrossYield)
} finally {
  emitter.close()
  LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
}
