package io.joern.vishap.checkerdsl

import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, CfgNode, Expression, Method}
import io.shiftleft.semanticcpg.language._

object CheckerDSL {

  final class MethodCache[V](compute: Method => V) {
    private val memo = scala.collection.mutable.Map.empty[Long, V]
    def apply(m: Method): V = memo.getOrElseUpdate(m.id(), compute(m))
  }

  final class ResolutionCache[V](compute: (String, Method, Int) => Option[V], cacheNone: Boolean = false) {
    private val memo = scala.collection.mutable.Map.empty[(String, Long, Int), Option[V]]
    def apply(identName: String, m: Method, line: Int): Option[V] = {
      val key = (identName, m.id(), line)
      memo.get(key) match {
        case Some(cached) => cached
        case None =>
          val result = compute(identName, m, line)
          if (result.isDefined || cacheNone) memo(key) = result
          result
      }
    }
  }

  final class Materialized[T](build: => List[T]) {
    lazy val list: List[T] = build
    def iterator: Iterator[T] = list.iterator
  }

  sealed trait Confidence
  case object High extends Confidence
  case object Medium extends Confidence

  case object Low extends Confidence
  case object Suppressed extends Confidence

  def evidenceGate[A, B](a: Option[A], b: Option[B])(unsafe: (A, B) => Boolean, safeGuard: => Boolean = false): Confidence =
    (a, b) match {
      case (Some(av), Some(bv)) if unsafe(av, bv) => High
      case (Some(_), Some(_))                     => Suppressed
      case _ if safeGuard                         => Suppressed
      case (None, None)                           => Suppressed
      case _                                      => Medium
    }

  sealed trait RelayDirection

  case object SameFunctionAlias extends RelayDirection

  case object CrossFunctionAddressOf extends RelayDirection

  case object CrossFunctionArrayPass extends RelayDirection

  def relay(direction: RelayDirection)(m: Method)(predicate: Expression => Boolean): List[Expression] =
    direction match {
      case SameFunctionAlias      => PointsToTaintRelay.relayedTaintSources(m)(predicate)
      case CrossFunctionAddressOf => PointsToTaintRelay.relayedTaintFromCallerAddressOf(m)(predicate)
      case CrossFunctionArrayPass => PointsToTaintRelay.relayedTaintFromCallerArrayPass(m)(predicate)
    }

  private lazy val globalSourceMaterialized: List[CfgNode] =
    (cpg.method.parameter ++ CheckerCommon.externalInputSource).l

  private val scopedSourceCache = new MethodCache[List[CfgNode]](m => {
    val fullNeighborhood = Iterator.single(m).repeat(_.caller)(_.maxDepth(4).emit).dedup.l
    val neighborhood =
      if (fullNeighborhood.size <= CheckerCommon.closureCap) fullNeighborhood
      else Iterator.single(m).repeat(_.caller)(_.maxDepth(1).emit).dedup.l
    (neighborhood.iterator.parameter ++ CheckerCommon.externalInputSource).l
  })

  def adaptiveSource(m: Method): Iterator[CfgNode] =
    if (CheckerCommon.useWideOpenSources) globalSourceMaterialized.iterator
    else scopedSourceCache(m).iterator

  final case class FlowStep(file: String, rawLine: Int, lineStart: Int, lineEnd: Int, method: String, code: String)

  object FlowStep {

    def of(e: AstNode): FlowStep = {
      val file = e.file.name.headOption.getOrElse("?")
      val line = e.lineNumber.getOrElse(-1)
      val methodName = e.start.repeat(_.astParent)(_.until(_.isMethod)).isMethod.name.headOption.getOrElse("?")
      FlowStep(file, line, line, line, methodName, e.code)
    }

    def ofWidened(e: AstNode, enclosing: Method): FlowStep =
      of(e).copy(lineStart = enclosing.lineNumber.getOrElse(-1), lineEnd = enclosing.lineNumberEnd.getOrElse(-1))
  }

  final class Emitter(outFile: String) {
    private val writer = new java.io.BufferedWriter(new java.io.FileWriter(outFile))
    writer.write("[")
    private var wroteAny = false

    private val seenSinkKeys = scala.collection.mutable.Set.empty[(String, Int, String)]

    private def emitJson(
        confidence: Confidence,
        source: FlowStep,
        sink: FlowStep,
        flow: List[FlowStep],
        summary: Option[String],
        resolvedFacts: Map[String, String],
        oracleKey: Option[(String, Int)] = None
    ): Unit = {
      require(confidence != Suppressed, "never call Emitter.emit for a Suppressed finding - just don't emit")
      require(flow.nonEmpty, "flow must have at least one step")
      val sinkKey = (sink.file, sink.rawLine, flow.last.code)
      if (!seenSinkKeys.contains(sinkKey)) {
      seenSinkKeys += sinkKey
      val confStr = confidence match {
        case High => "high"
        case Medium => "medium"
        case Low => "low"
        case Suppressed => throw new IllegalStateException("unreachable: guarded by the require above")
      }
      val stepsJson = flow.map { s =>
        s"""{"file":"${CheckerCommon.esc(s.file)}","line_start":${s.lineStart},"line_end":${s.lineEnd},"method":"${CheckerCommon.esc(s.method)}","code_snippet":"${CheckerCommon.esc(s.code)}"}"""
      }.mkString(",")
      val summaryField = summary.map(s => s""","value_range_summary":"${CheckerCommon.esc(s)}"""").getOrElse("")
      val resolvedFactsField =
        if (resolvedFacts.isEmpty) ""
        else s""","resolved_facts":{${resolvedFacts.map { case (k, v) => s""""${CheckerCommon.esc(k)}":"${CheckerCommon.esc(v)}"""" }.mkString(",")}}"""
      val oracleKeyField = oracleKey.map { case (identName, line) =>
        s""","oracle_ident_name":"${CheckerCommon.esc(identName)}","oracle_line":$line"""
      }.getOrElse("")
      val json =
        s"""{"source_file":"${CheckerCommon.esc(source.file)}","source_line":${source.rawLine},"sink_file":"${CheckerCommon.esc(sink.file)}","sink_line":${sink.rawLine},"engine_confidence":"$confStr"$summaryField$resolvedFactsField$oracleKeyField,"flow":[$stepsJson]}"""
      if (wroteAny) writer.write(",")
      writer.write(json)
      writer.flush()
      wroteAny = true
      }
    }

    def emit(confidence: Confidence, flow: List[FlowStep], summary: Option[String] = None, resolvedFacts: Map[String, String] = Map.empty): Unit =
      emitJson(confidence, flow.head, flow.last, flow, summary, resolvedFacts)

    def emit(confidence: Confidence, source: FlowStep, sink: FlowStep, flow: List[FlowStep], summary: Option[String]): Unit =
      emitJson(confidence, source, sink, flow, summary, Map.empty)

    def emit(confidence: Confidence, source: FlowStep, sink: FlowStep, flow: List[FlowStep], summary: Option[String], resolvedFacts: Map[String, String]): Unit =
      emitJson(confidence, source, sink, flow, summary, resolvedFacts)

    def emitOracleGated(confidence: Confidence, flow: List[FlowStep], summary: Option[String], resolvedFacts: Map[String, String], oracleKey: (String, Int)): Unit =
      emitJson(confidence, flow.head, flow.last, flow, summary, resolvedFacts, Some(oracleKey))

    def emitOracleGated(confidence: Confidence, source: FlowStep, sink: FlowStep, flow: List[FlowStep], summary: Option[String], resolvedFacts: Map[String, String], oracleKey: (String, Int)): Unit =
      emitJson(confidence, source, sink, flow, summary, resolvedFacts, Some(oracleKey))

    def close(): Unit = { writer.write("]"); writer.close() }
  }
}

object TaintPipeline {
  import io.joern.dataflowengineoss.language.Path

  final case class Discovery(flows: List[Path], relayFlows: List[Path], remainingSinks: List[Expression]) {
    def allFlows: List[Path] = flows ++ relayFlows
  }

  final class Builder(source: Method => Iterator[CfgNode], sinkAll: () => List[Expression]) {
    private var relaySteps: List[(CheckerDSL.RelayDirection, Expression => Boolean)] = Nil

    def relay(direction: CheckerDSL.RelayDirection, taintPredicate: Expression => Boolean = null): Builder = {
      val pred =
        if (taintPredicate != null) taintPredicate
        else (x: Expression) => CheckerCommon.relayCallDepthCap match {
          case Some(depth) =>
            import io.joern.dataflowengineoss.queryengine.{EngineConfig, EngineContext}
            implicit val engineContext: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = depth))
            Iterator.single(x: CfgNode).reachableByFlows(source(x.method)).nonEmpty
          case None =>
            Iterator.single(x: CfgNode).reachableByFlows(source(x.method)).nonEmpty
        }
      relaySteps = relaySteps :+ (direction -> pred)
      this
    }

    def discover(): Discovery = {
      val sinks = sinkAll()
      val flows: List[Path] =
        if (sinks.isEmpty) Nil
        else if (CheckerCommon.useWideOpenSources) {
          sinks.iterator.reachableByFlows(source(sinks.head.method)).l
        } else {
          def solve(chunk: List[Expression], src: List[CfgNode]): List[Path] = CheckerCommon.mainPassCallDepthCap match {
            case Some(depth) =>
              import io.joern.dataflowengineoss.queryengine.{EngineConfig, EngineContext}
              implicit val engineContext: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = depth))
              chunk.iterator.reachableByFlows(src.iterator).l
            case None => chunk.iterator.reachableByFlows(src.iterator).l
          }
          sinks.groupBy(_.method).flatMap { case (m, sinksInMethod) =>
            val src = source(m).l
            val t0 = System.currentTimeMillis()
            val res = CheckerCommon.mainPassSinkChunk match {
              case Some(k) if sinksInMethod.size > k => sinksInMethod.grouped(k).flatMap(chunk => solve(chunk, src)).toList
              case _ => solve(sinksInMethod, src)
            }
            CheckerCommon.discoverLog.foreach { path =>
              val line = s"${m.fullName}\t${sinksInMethod.size}\t${src.size}\t${res.size}\t${System.currentTimeMillis() - t0}\n"
              java.nio.file.Files.write(java.nio.file.Paths.get(path), line.getBytes, java.nio.file.StandardOpenOption.CREATE, java.nio.file.StandardOpenOption.APPEND)
            }
            res
          }.toList
        }
      var taintedIds: Set[Long] = flows.flatMap(_.elements.lastOption.map(_.id())).toSet
      val relayFlows: List[Path] = relaySteps.flatMap { case (direction, pred) =>
        val remaining = sinks.filterNot(s => taintedIds.contains(s.id()))
        val found: List[Path] = remaining.groupBy(_.method).flatMap { case (m, sinksInMethod) =>
          val relayed = CheckerDSL.relay(direction)(m)(pred)
          if (relayed.isEmpty) Nil
          else CheckerCommon.relayCallDepthCap match {
            case Some(depth) =>
              import io.joern.dataflowengineoss.queryengine.{EngineConfig, EngineContext}
              implicit val engineContext: EngineContext = EngineContext(config = EngineConfig(maxCallDepth = depth))
              sinksInMethod.iterator.reachableByFlows(relayed).l
            case None =>
              sinksInMethod.iterator.reachableByFlows(relayed).l
          }
        }.toList
        taintedIds = taintedIds ++ found.flatMap(_.elements.lastOption.map(_.id()))
        found
      }
      val remainingSinks = sinks.filterNot(s => taintedIds.contains(s.id()))
      Discovery(flows, relayFlows, remainingSinks)
    }
  }

  def apply(source: Method => Iterator[CfgNode], sink: => List[Expression]): Builder =
    new Builder(source, () => sink)
}

object GlobalRelay {
  import io.shiftleft.codepropertygraph.generated.nodes.Identifier

  private def namespacePrefixOpt(m: Method): Option[String] = {
    val fn = m.fullName
    val dotIdx = fn.indexOf('.')
    if (dotIdx >= 0) Some(fn.substring(0, dotIdx)) else None
  }

  def apply(isTainted: Identifier => Boolean, namespaceAware: Boolean = false): Method => Set[String] = {
    val writes: List[((String, String), Option[String])] = cpg.call.name("<operator>.assignment").l.flatMap { a =>
      val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }
      val rhsIdentOpt = a.argument.l.drop(1).headOption.collect { case i: Identifier => i }
      (lhsGlobalOpt, rhsIdentOpt) match {
        case (Some(g), Some(rhsIdent)) if isTainted(rhsIdent) =>
          Some(((g.name, g.typeFullName), namespacePrefixOpt(a.method)))
        case _ => None
      }
    }
    val taintedKeys: Set[(String, String)] = writes.map(_._1).toSet
    val taintedNamespacesByKey: Map[(String, String), Set[Option[String]]] =
      writes.groupBy(_._1).view.mapValues(_.map(_._2).toSet).toMap

    (m: Method) => {
      lazy val readerNs = namespacePrefixOpt(m)
      m.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
        a.argument.l.drop(1).headOption.collect {
          case i: Identifier if i.code.startsWith("<global> ") =>
            val key = (i.name, i.typeFullName)
            val matches =
              if (namespaceAware) taintedNamespacesByKey.getOrElse(key, Set.empty).contains(readerNs)
              else taintedKeys.contains(key)
            if (matches) a.argument.l.headOption.collect { case li: Identifier => li.name } else None
        }.flatten
      }.toSet
    }
  }
}

final class Classify[A, B] private (a: Option[A], b: Option[B], unsafeFn: (A, B) => Boolean, guardFn: () => Boolean) {

  def unsafeIf(unsafe: (A, B) => Boolean): Classify[A, B] = new Classify(a, b, unsafe, guardFn)

  def safeIf(safeGuard: => Boolean): Classify[A, B] = new Classify(a, b, unsafeFn, () => safeGuard)

  def decide: CheckerDSL.Confidence = CheckerDSL.evidenceGate(a, b)(unsafeFn, guardFn())
}

object Classify {

  def apply[A, B](a: Option[A], b: Option[B]): Classify[A, B] =
    new Classify(a, b, (_: A, _: B) => false, () => false)
}
