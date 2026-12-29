// CWE-129: improper validation of array index.
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, ControlStructure, Expression, Identifier, Literal, Method, MethodParameterIn, TypeDecl}
import CheckerCommon.{closureCap => _, *}
import CheckerDSL._

val closureCap = 15

sealed trait BranchStatus
case object Transparent extends BranchStatus
case object Dead extends BranchStatus
case object RealBranch extends BranchStatus

def literalIntValueForGlobalScan(e: Expression): Option[Int] = e match {
  case lit: Literal =>
    scala.util.Try(lit.code.trim.stripSuffix("L").stripSuffix("U").stripSuffix("u").toInt).toOption
  case i: Identifier if julietTestSupportGlobalConstants.contains(i.name) =>
    julietTestSupportGlobalConstants.get(i.name)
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

def literalBoolCondition(condExpr: Expression): Option[Boolean] = condExpr match {
  case lit: Literal =>
    val c = lit.code.trim
    if (c == "1" || c == "true") Some(true)
    else if (c == "0" || c == "false") Some(false)
    else None
  case i: Identifier =>
    i.file.name.headOption.flatMap(fn => resolvesToLiteralConstGlobal(i.name, fn)).map(_ != 0)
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
  case other => literalIntValue(other).map(_ != 0)
}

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

lazy val julietTestSupportGlobalConstants: Map[String, Int] = Map(
  "GLOBAL_CONST_TRUE" -> 1,
  "GLOBAL_CONST_FALSE" -> 0
)

val allAssignmentCallsInMethodMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
def allAssignmentCallsInMethod(m: Method): List[Call] =
  allAssignmentCallsInMethodMemo.getOrElseUpdate(m.id(), m.ast.isCall.filter(_.name == "<operator>.assignment").l)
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
  case i: Identifier if julietTestSupportGlobalConstants.contains(i.name) =>
    julietTestSupportGlobalConstants.get(i.name)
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
  case c: Call if c.name == "<operator>.multiplication" =>
    val args = c.argument.l
    if (args.size == 2) for { a <- literalIntValue(args(0)); b <- literalIntValue(args(1)) } yield a * b else None
  case c: Call if c.name == "<operator>.minus" && c.argument.l.size == 1 =>
    literalIntValue(c.argument(1)).map(v => -v)
  case c: Call if c.name == "<operator>.sizeOf" && c.argument.l.size == 1 =>
    sizeofBasicType(c.argument(1))
  case i: Identifier =>
    val m = i.method
    val refLine = i.lineNumber.getOrElse(Int.MinValue)
    val assigns = allAssignmentCallsInMethod(m).filter { a =>
      a.argument.l.headOption.exists { case id: Identifier => id.name == i.name; case _ => false } &&
      a.lineNumber.getOrElse(Int.MaxValue) < refLine
    }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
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
    localResolved.orElse(i.file.name.headOption.flatMap(fn => resolvesToLiteralConstGlobal(i.name, fn)))
  case c: Call if c.argument.isEmpty && c.callee.nonEmpty =>
    val calleeM = c.callee.head
    val returnExprs = calleeM.methodReturn.toReturn.astChildren.l.collect { case e: Expression => e }
    val resolved = returnExprs.flatMap(literalIntValue)
    if (returnExprs.nonEmpty && resolved.size == returnExprs.size && resolved.distinct.size == 1) Some(resolved.head)
    else None
  case _ => None
}

def sizeofBasicType(e: Expression): Option[Int] = e match {
  case i: Identifier => fixedWidthTypeByteSizes.get(i.name.replaceAll("\\s+", "").toLowerCase)
  case _ => None
}
lazy val fixedWidthTypeByteSizes: Map[String, Int] = Map(
  "char" -> 1, "unsignedchar" -> 1, "signedchar" -> 1, "uint8_t" -> 1, "int8_t" -> 1,
  "u_char" -> 1, "byte" -> 1, "bool" -> 1, "_Bool" -> 1,
  "short" -> 2, "unsignedshort" -> 2, "uint16_t" -> 2, "int16_t" -> 2,
  "int" -> 4, "unsignedint" -> 4, "uint32_t" -> 4, "int32_t" -> 4, "float" -> 4,
  "uint64_t" -> 8, "int64_t" -> 8, "double" -> 8,
  "wchar_t" -> 4
)

def isMaskedIndex(idxExpr: Expression, arraySize: Int): Boolean = idxExpr match {
  case c: Call if c.name == "<operator>.and" && c.argument.l.size == 2 =>
    val args = c.argument.l
    literalIntValue(args(0)).exists(m => m >= 0 && m < arraySize) ||
      literalIntValue(args(1)).exists(m => m >= 0 && m < arraySize)
  case _ => false
}

def declaredArraySize(identName: String, m: Method, beforeLine: Int = Int.MaxValue): Option[Int] = {
  val candidates = m.local.name(identName).l
  val scopedLocal = candidates.filter(_.lineNumber.getOrElse(Int.MaxValue) <= beforeLine)
    .sortBy(_.lineNumber.getOrElse(Int.MinValue)).lastOption
    .orElse(candidates.headOption)
  scopedLocal.map(_.typeFullName).flatMap { t =>
    CapacityResolution.firstArrayDim(t).orElse("""\[(\d+)\]""".r.findFirstMatchIn(t).flatMap(_.group(1).toIntOption))
  }
}

def resolveTypeDeclForType(typeFullName: String): Option[TypeDecl] = {
  val stripped = typeFullName.replace("*", "").trim
  cpg.typeDecl.filter(_.fullName == stripped).headOption.flatMap { td =>
    td.aliasTypeFullName match {
      case Some(real) => cpg.typeDecl.filter(_.fullName == real).headOption
      case None        => Some(td)
    }
  }
}
def declaredFieldArraySize(baseTypeFullName: String, fieldName: String): Option[Int] =
  resolveTypeDeclForType(baseTypeFullName).flatMap { td =>
    td.member.name(fieldName).typeFullName.headOption.flatMap { t =>
      CapacityResolution.firstArrayDim(t).orElse("""\[(\d+)\]""".r.findFirstMatchIn(t).flatMap(_.group(1).toIntOption))
    }
  }
def arraySizeOfIndexAccess(iac: Call): Option[Int] = iac.argument.l.headOption match {
  case Some(i: Identifier) => declaredArraySize(i.name, iac.method, iac.lineNumber.getOrElse(Int.MaxValue))
  case Some(fa: Call) if fa.name == "<operator>.indirectFieldAccess" || fa.name == "<operator>.fieldAccess" =>
    for {
      base      <- fa.argument.l.headOption.collect { case i: Identifier => i }
      fieldName <- fa.argument.l.drop(1).headOption.map(_.code)
      size      <- declaredFieldArraySize(base.typeFullName, fieldName)
    } yield size
  case _ => None
}

def declaredArraySizeFromIdentType(ident: Identifier): Option[Int] =
  CapacityResolution.firstArrayDim(ident.typeFullName)
    .orElse("""\[(\d+)\]""".r.findFirstMatchIn(ident.typeFullName).flatMap(_.group(1).toIntOption))
    .orElse(designatedInitializerArraySize(ident.name))

val designatorPattern = """\[\s*([A-Za-z_][A-Za-z0-9_]*|\d+)\s*\]\s*=(?!=)""".r

lazy val globalArrayInitializerByName: Map[String, Call] =
  cpg.method.name("<global>").ast.isCall.name("<operator>.assignment").l.flatMap { a =>
    val nameOpt = a.argument.l.headOption.collect { case i: Identifier => i.name }
    val initOpt = a.argument.l.drop(1).headOption.collect { case c: Call if c.name == "<operator>.arrayInitializer" => c }
    (nameOpt, initOpt) match {
      case (Some(n), Some(c)) => Some(n -> c)
      case _ => None
    }
  }.toMap
val designatedInitializerArraySizeMemo = scala.collection.mutable.Map.empty[String, Option[Int]]
def designatedInitializerArraySize(identName: String): Option[Int] =
  designatedInitializerArraySizeMemo.getOrElseUpdate(identName, {
    globalArrayInitializerByName.get(identName).flatMap { initCall =>
      val values = designatorPattern.findAllMatchIn(initCall.code).flatMap { m =>
        val tok = m.group(1)
        tok.toIntOption.orElse(MacroConstants.valueOf(tok).map(_.toInt)).orElse(CapacityResolution.globalConstIntValues.get(tok))
      }.toList
      if (values.isEmpty) None else Some(values.max + 1)
    }
  })

val fullRangeUnsigned8BitTypes = Set("uint8_t", "unsigned char", "u_char", "byte", "u8", "uint8")
def indexTypeMaxValue(idxExpr: Expression): Option[Int] = idxExpr match {
  case i: Identifier if fullRangeUnsigned8BitTypes.contains(i.typeFullName.trim) => Some(255)
  case _ => None
}

val indexBoundsCheckOps = Set(
  "<operator>.lessThan", "<operator>.lessEqualsThan",
  "<operator>.greaterThan", "<operator>.greaterEqualsThan"
)
def isBoundsCheckedSomewhere(idxExpr: Expression): Boolean = idxExpr match {
  case i: Identifier =>
    val sinkLine = idxExpr.lineNumber.getOrElse(Int.MinValue)
    i.method.ast.isCall.name(indexBoundsCheckOps.toSeq: _*).l.exists { g =>
      g.lineNumber.getOrElse(Int.MaxValue) < sinkLine &&
        g.argument.l.exists { case gi: Identifier => gi.name == i.name; case _ => false }
    }
  case _ => false
}

def isElemFieldAssignTarget(c: Call): Boolean = c.astParent match {
  case f: Call if (f.name == "<operator>.fieldAccess" || f.name == "<operator>.indirectFieldAccess") &&
      f.argument.l.headOption.exists(_.id() == c.id()) => isAssignTarget(f)
  case _ => false
}
def indexWriteSink = cpg.call.filter(_.name == "<operator>.indirectIndexAccess").filter(c => isAssignTarget(c) || isElemFieldAssignTarget(c))
def sink = indexWriteSink.argument(2)

val scopedSourceMemo: scala.collection.mutable.Map[Long, List[io.shiftleft.codepropertygraph.generated.nodes.CfgNode]] = scala.collection.mutable.Map.empty
def scopedSource(m: Method): Iterator[io.shiftleft.codepropertygraph.generated.nodes.CfgNode] = {
  val cached = scopedSourceMemo.getOrElseUpdate(m.id(), {
    val fullNeighborhood = Iterator.single(m).repeat(_.caller)(_.maxDepth(4).emit).dedup.l
    val neighborhood =
      if (fullNeighborhood.size <= closureCap) fullNeighborhood
      else Iterator.single(m).repeat(_.caller)(_.maxDepth(1).emit).dedup.l
    (neighborhood.iterator.parameter ++ externalInputSource).l
  })
  cached.iterator
}

def valueSummary(arraySizeOpt: Option[Int], indexOpt: Option[Int]): String = {
  val sizeStr = arraySizeOpt.map(v => s"$v elements (resolved)").getOrElse("could not be resolved to a compile-time constant")
  val idxStr = indexOpt.map(v => s"$v (resolved)").getOrElse("could not be resolved to a compile-time constant")
  s"array size: $sizeStr; index: $idxStr"
}

def valueFacts(arraySizeOpt: Option[Int], indexOpt: Option[Int]): Map[String, String] = Map(
  "array_size" -> arraySizeOpt.map(v => s"$v elements (resolved)").getOrElse("unresolved"),
  "index" -> indexOpt.map(v => s"$v (resolved)").getOrElse("unresolved")
)

import ValueRangeQueryApi._
new ValueRangeCpgPass(cpg).createAndApply()

import InterproceduralVRAQueryApi._
InterproceduralVRA.run(cpg)

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

FunctionSummaryCpgPass.run(cpg)

def vraClassify(sinkExpr: Expression): Option[(Boolean, String)] = {
  val sizeOpt = sinkExpr.astParent match {
    case c: Call if c.name == "<operator>.indirectIndexAccess" => arraySizeOfIndexAccess(c)
    case _ => None
  }
  (sizeOpt, sinkExpr.valueRange) match {
    case (Some(_), Bottom) => Some((true, "sink unreachable: VRA proves the guarding condition cannot hold"))
    case (Some(size), Range(Finite(lo), Finite(hi))) =>
      val summary = s"VRA-resolved index range [$lo, $hi] against array size $size"
      Some((lo >= 0 && hi < size, summary))
    case (Some(size), _) =>
      sinkExpr.valueRangeCrossFn match {
        case Range(Finite(lo), Finite(hi)) if lo < 0 || hi >= size =>
          Some((false, s"VRA cross-function-resolved index range [$lo, $hi] against array size $size"))
        case Range(Finite(_), Finite(_)) =>
          sinkExpr.valueRangeCrossFnClosed match {
            case Some(Range(Finite(lo), Finite(hi))) if lo >= 0 && hi < size =>
              Some((true, s"VRA cross-function-resolved (closed caller set) index range [$lo, $hi] against array size $size"))
            case _ => None
          }
        case _ => None
      }
    case _ => None
  }
}

val allIndexSinks = sink.l
lazy val vraDecided: List[(Expression, Boolean, String)] =
  if (totalParameterCount <= adaptiveThreshold)
    allIndexSinks.flatMap(s => vraClassify(s).map { case (safe, summary) => (s, safe, summary) })
  else Nil
val vraDecidedIds = vraDecided.map(_._1.id()).toSet

def indexReadSink = cpg.call.filter(_.name == "<operator>.indirectIndexAccess")
  .filterNot(c => isAssignTarget(c) || isElemFieldAssignTarget(c)).argument(2)
lazy val vraDecidedReads: List[(Expression, Boolean, String)] =
  if (totalParameterCount <= adaptiveThreshold)
    indexReadSink.l.flatMap(s => vraClassify(s).map { case (safe, summary) => (s, safe, summary) })
  else Nil
def vraTaintSourceExcluded = allIndexSinks.filterNot(s => vraDecidedIds.contains(s.id()))

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def recordIndexAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "array_index_safety", question)
  (identName, sinkLine)
}

var taintedSinkIds: Set[Long] = Set.empty

def classifyAndEmit(f: io.joern.dataflowengineoss.language.Path): Unit = {
  val elems = f.elements.l
  val sinkElem = elems.last
  sinkElem match { case e: Expression => taintedSinkIds = taintedSinkIds + e.id(); case _ => () }

  val (confidence, summary, sinkMethodOpt, facts, oracleKeyOpt): (Confidence, String, Option[Method], Map[String, String], Option[(String, Int)]) = sinkElem match {
    case sinkExpr: Expression =>
      val indexAccessCallOpt: Option[Call] = sinkExpr.astParent match {
        case c: Call if c.name == "<operator>.indirectIndexAccess" => Some(c)
        case _ => None
      }
      val (arraySizeOpt, indexOpt, methodOpt) = indexAccessCallOpt match {
        case Some(iac) =>
          val arraySize = arraySizeOfIndexAccess(iac)
          val idx = literalIntValue(sinkExpr)
          (arraySize, idx, Some(iac.method))
        case None => (None, None, None)
      }
      val summ = valueSummary(arraySizeOpt, indexOpt)
      val fcts = valueFacts(arraySizeOpt, indexOpt)
      val maskedSafe = indexOpt.isEmpty && arraySizeOpt.exists(size => isMaskedIndex(sinkExpr, size))
      (arraySizeOpt, indexOpt) match {
        case (Some(size), Some(idx)) if idx >= 0 && idx < size => return
        case (Some(_), Some(_)) => (High, summ, methodOpt, fcts, None)
        case _ if maskedSafe => return
        case (None, None) => return
        case _ =>
          val validatedViaCallee = sinkExpr match {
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
          if (validatedViaCallee) return
          val oracleKeyHere: Option[(String, Int)] = sinkExpr match {
            case idx: Identifier =>
              val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
              val question = s"The array index `${idx.name}` here indexes an array whose capacity is " +
                s"${arraySizeOpt.map(s => s"resolved to $s elements").getOrElse("unresolved")}, and the index " +
                s"itself ${if (indexOpt.isDefined) "also resolves to a value, but isn't provably in-bounds by " +
                  s"this checker's own structural check," else "does not resolve to a value"} - is this specific " +
                s"array access provably within bounds here, given everything in this function?"
              Some(recordIndexAmbiguous(sinkLine, idx.name, idx.method, question))
            case _ => None
          }
          (Medium, summ, methodOpt, fcts, oracleKeyHere)
      }
    case _ => return
  }

  val flow = sinkMethodOpt match {
    case Some(m) => elems.init.map(FlowStep.of) :+ FlowStep.ofWidened(sinkElem, m)
    case None => elems.map(FlowStep.of)
  }
  val callerEvidence: List[Call] = elems.headOption match {
    case Some(param: MethodParameterIn) => callerEvidenceSteps(param)
    case _ => Nil
  }
  if (callerEvidence.isEmpty) {
    oracleKeyOpt match {
      case Some(key) => emitter.emitOracleGated(confidence, flow, Some(summary), facts, key)
      case None => emitter.emit(confidence, flow, Some(summary), facts)
    }
  } else {
    val displayFlow = callerEvidence.map(FlowStep.of) ++ flow
    oracleKeyOpt match {
      case Some(key) => emitter.emitOracleGated(confidence, flow.head, flow.last, displayFlow, Some(summary), facts, key)
      case None => emitter.emit(confidence, flow.head, flow.last, displayFlow, Some(summary), facts)
    }
  }
}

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

try {
  vraDecided.foreach { case (sinkExpr, safe, summary) =>
    if (!safe) {
      emitter.emit(High, List(FlowStep.of(sinkExpr)), Some(summary))
    }
  }
  vraDecidedReads.foreach { case (sinkExpr, safe, summary) =>
    if (!safe) {
      emitter.emit(High, List(FlowStep.of(sinkExpr)), Some(summary + " (array read)"))
    }
  }

  indexReadSink.l.foreach { sinkExpr =>
    if (!taintedSinkIds.contains(sinkExpr.id()) && !vraDecidedIds.contains(sinkExpr.id())) {
      sinkExpr.astParent match {
        case iac: Call if iac.name == "<operator>.indirectIndexAccess" =>
          val arraySizeOpt = iac.argument.l.headOption.collect { case i: Identifier => i }.flatMap(declaredArraySizeFromIdentType)
          val idxMaxOpt = indexTypeMaxValue(sinkExpr)
          (arraySizeOpt, idxMaxOpt) match {
            case (Some(arraySize), Some(maxVal))
                if maxVal >= arraySize && literalIntValue(sinkExpr).isEmpty && !isBoundsCheckedSomewhere(sinkExpr) =>
              val summary = s"array has $arraySize declared elements (implicit-size designated-initializer array), " +
                s"but index's declared type permits values up to $maxVal with no bounds check found"
              sinkExpr match {
                case idx: Identifier =>
                  val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
                  val question = s"The index `${idx.name}` here has a declared type permitting values up to " +
                    s"$maxVal, indexing an implicit-size array with $arraySize declared elements, with no bounds " +
                    s"check this checker recognizes - is this specific array access provably within bounds here, " +
                    s"given everything in this function?"
                  emitter.emitOracleGated(Medium, List(FlowStep.of(sinkExpr)), Some(summary), Map.empty, recordIndexAmbiguous(sinkLine, idx.name, idx.method, question))
                case _ => emitter.emit(Medium, List(FlowStep.of(sinkExpr)), Some(summary))
              }
            case _ => ()
          }
        case _ => ()
      }
    }
  }

  def eraseBeginOffsetSink(c: Call): Option[(Expression, Identifier)] =
    if (c.name == "erase" && c.argument.l.size == 2) {
      (c.argument.l.headOption, c.argument.l.drop(1).headOption) match {
        case (Some(receiver), Some(addCall: Call)) if addCall.name == "<operator>.addition" =>
          addCall.argument.l match {
            case List(beginCall: Call, idxExpr: Identifier)
                if beginCall.name == "begin" && beginCall.argument.l.headOption.exists(_.code.trim == receiver.code.trim) =>
              Some((receiver, idxExpr))
            case _ => None
          }
        case _ => None
      }
    } else None

  cpg.call.name("erase").l.foreach { c =>
    eraseBeginOffsetSink(c).foreach { case (receiver, idxExpr) =>
      val m = c.method
      val sinkLine = c.lineNumber.getOrElse(Int.MaxValue)
      val guardedSomewhere = m.ast.isCall.name(
        "<operator>.lessThan", "<operator>.lessEqualsThan", "<operator>.greaterThan",
        "<operator>.greaterEqualsThan", "<operator>.equals", "<operator>.notEquals"
      ).l.exists { g =>
        g.lineNumber.getOrElse(Int.MaxValue) < sinkLine &&
          g.argument.l.exists { case i: Identifier => i.name == idxExpr.name; case _ => false }
      }
      if (!guardedSomewhere) {
        val summary = s"'${c.code}' erases at '${receiver.code}.begin() + ${idxExpr.name}' with no earlier check of '${idxExpr.name}' against '${receiver.code}.size()' (or any bound) - can be end() if unreached"
        val question = s"'${c.code}' erases at '${receiver.code}.begin() + ${idxExpr.name}' with no earlier " +
          s"check of '${idxExpr.name}' against '${receiver.code}.size()' this checker recognizes - is " +
          s"'${idxExpr.name}' provably within '${receiver.code}'s bounds at this point, given everything in " +
          s"this function?"
        emitter.emitOracleGated(Medium, List(FlowStep.of(idxExpr), FlowStep.of(c)), Some(summary), Map.empty, recordIndexAmbiguous(sinkLine, idxExpr.name, idxExpr.method, question))
      }
    }
  }

  val discovery = TaintPipeline(adaptiveSource, vraTaintSourceExcluded)
    .relay(SameFunctionAlias)
    .relay(CrossFunctionAddressOf)
    .discover()
  discovery.allFlows.foreach(classifyAndEmit)

  val taintedGlobalWrites: Set[(String, String)] = cpg.call.filter(_.name == "<operator>.assignment").l.flatMap { a =>
    val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }
    val rhsIdentOpt = a.argument.l.drop(1).headOption.collect { case i: Identifier => i }
    (lhsGlobalOpt, rhsIdentOpt) match {
      case (Some(g), Some(rhsIdent)) =>
        val src = if (useWideOpenSources) (cpg.method.parameter ++ externalInputSource) else scopedSource(a.method)
        if (Iterator.single(rhsIdent: Expression).reachableByFlows(src).nonEmpty) Some((g.name, g.typeFullName)) else None
      case _ => None
    }
  }.toSet

  def globalRelayedTaintedNames(m: Method): Set[String] =
    m.ast.isCall.filter(_.name == "<operator>.assignment").l.flatMap { a =>
      a.argument.l.drop(1).headOption.collect {
        case i: Identifier if i.code.startsWith("<global> ") && taintedGlobalWrites.contains((i.name, i.typeFullName)) =>
          a.argument.l.headOption.collect { case li: Identifier => li.name }
      }.flatten
    }.toSet

  vraTaintSourceExcluded.groupBy(_.method).foreach { case (m, sinksInMethod) =>
    val remaining = sinksInMethod.filterNot(s => taintedSinkIds.contains(s.id()))
    val relayedNames = globalRelayedTaintedNames(m)
    if (remaining.nonEmpty && relayedNames.nonEmpty) {
      val relayedExprs = m.ast.isIdentifier.name(relayedNames.toSeq: _*).l
      if (relayedExprs.nonEmpty) remaining.iterator.reachableByFlows(relayedExprs.iterator).foreach(classifyAndEmit)
    }
  }

  vraTaintSourceExcluded.foreach {
    case sinkExpr: Expression if !taintedSinkIds.contains(sinkExpr.id()) =>
      val indexAccessCallOpt: Option[Call] = sinkExpr.astParent match {
        case c: Call if c.name == "<operator>.indirectIndexAccess" => Some(c)
        case _ => None
      }
      indexAccessCallOpt.foreach { iac =>
        val arraySizeOpt = arraySizeOfIndexAccess(iac)
        val indexOpt = literalIntValue(sinkExpr)
        val sinkLine = sinkExpr.lineNumber.getOrElse(Int.MaxValue)
        val touchesExternal = indexOpt.isEmpty && (sinkExpr match {
          case i: Identifier => touchesExternalInputSource(i.name, iac.method, sinkLine)
          case _ => false
        })
        val decided: Option[(String, String, Option[(String, Int)])] = (arraySizeOpt, indexOpt) match {
          case (Some(size), Some(idx)) if idx < 0 || idx >= size => Some(("high", valueSummary(arraySizeOpt, indexOpt), None))
          case (_, None) if touchesExternal =>
            val oracleKeyHere: Option[(String, Int)] = sinkExpr match {
              case i: Identifier =>
                val question = s"The array index `${i.name}` here traces to an external-input call (this " +
                  s"checker's own taint-independent fallback), indexing an array whose capacity is " +
                  s"${arraySizeOpt.map(s => s"resolved to $s elements").getOrElse("unresolved")} - is this " +
                  s"specific array access provably within bounds here, given everything in this function?"
                Some(recordIndexAmbiguous(sinkLine, i.name, i.method, question))
              case _ => None
            }
            Some(("medium", valueSummary(arraySizeOpt, None) + " (index traces to an external-input call)", oracleKeyHere))
          case _ => None
        }
        decided.foreach { case (confidence, summ, oracleKeyHere) =>
          val conf = if (confidence == "high") High else Medium
          oracleKeyHere match {
            case Some(key) => emitter.emitOracleGated(conf, List(FlowStep.of(sinkExpr)), Some(summ), Map.empty, key)
            case None => emitter.emit(conf, List(FlowStep.of(sinkExpr)), Some(summ))
          }
        }
      }
    case _ => ()
  }

  cpg.call.name("<operator>.indirectIndexAccess").l.foreach { iac =>
    iac.argument.l.drop(1).headOption.foreach { idx =>
      subtractionIndexOperands(idx).foreach { case (x, n) =>
        val sinkLine = idx.lineNumber.getOrElse(Int.MaxValue)
        if (!isProvenSafeSubtraction(x, n) && !isGuardedAgainstSubtractionUnderflow(x, n, idx.method, sinkLine) && !isDisjunctiveZeroGuarded(x, n, idx) && !isInsideAssertLikeCall(iac)) {
          val question = s"Index '${idx.code}' subtracts a literal from a value with no proven lower bound and " +
            s"no guard this checker recognizes - is this specific index provably non-negative here, given " +
            s"everything in this function?"
          emitter.emitOracleGated(Medium, List(FlowStep.of(idx)), Some(s"index '${idx.code}' subtracts a literal from a value with no proven lower bound and no guard found"), Map.empty, recordIndexAmbiguous(sinkLine, idx.code.take(80), idx.method, question))
        }
      }
    }
  }

  def canReturnNegativeConstant(m: Method): Boolean =
    m.ast.isReturn.l.exists { r =>
      r.astChildren.l.collect { case e: Expression => e }.exists(e => literalIntValue(e).exists(_ < 0))
    }

  cpg.call.name("<operator>.indirectIndexAccess").l.foreach { iac =>
    iac.argument.l.find(_.argumentIndex == 2).foreach {
      case callIdx: Call =>
        val callees = resolvedCallees(callIdx) ++ resolvedVirtualCallee(callIdx)
        if (callees.nonEmpty && callees.exists(canReturnNegativeConstant)) {
          val sinkLine = callIdx.lineNumber.getOrElse(Int.MaxValue)
          val question = s"The index here is the direct result of '${callIdx.name}', which can return a " +
            s"negative error code on some path, with no check preceding this index - is this specific index " +
            s"provably non-negative here, given everything in this function?"
          emitter.emitOracleGated(Medium, List(FlowStep.of(callIdx)), Some(s"index is the direct result of '${callIdx.name}', which can return a negative error code; no check precedes this index"), Map.empty, recordIndexAmbiguous(sinkLine, callIdx.code.take(80), callIdx.method, question))
        }
      case _ => ()
    }
  }
} finally {
  emitter.close()
  LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
}
