// CWE-121: stack-based buffer overflow.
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
      val writeLine = a.lineNumber.getOrElse(Int.MaxValue)
      resolveStrlenOfBuffer(rhsIdent.name, a.method, writeLine)
        .orElse(declaredCapacityCrossFn(rhsIdent.name, a.method, writeLine))
        .map(cap => ((g.name, g.typeFullName), cap))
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
              .orElse(globalRelayedCapacity(i.name, sinkCall.method, sinkLine))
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
        Classify(destCap, writeLen)
          .unsafeIf((d: Int, w: Int) => w > d || (needsNulByte && w == d))
          .safeIf(boundedByParamCheck || allocationMatchesLength || sizeofMatchesDest || validatedViaCallee(sinkExpr))
          .decide match {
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
      val arraySizeOpt = arrOpt.flatMap(n => declaredCapacity(n, sinkExpr.method, sinkLine))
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
              val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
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

  cpg.call.name("<operator>.assignment").l.foreach(emitDeadOverrideAcrossYield)
} finally {
  emitter.close()
  LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
}
