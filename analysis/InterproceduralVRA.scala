package io.joern.vishap.interprocvra

import flatgraph.DiffGraphBuilder
import io.shiftleft.codepropertygraph.generated.Cpg
import io.shiftleft.codepropertygraph.generated.nodes.{CfgNode, Call, Expression, Method}
import io.shiftleft.passes.ForkJoinParallelCpgPass
import io.shiftleft.semanticcpg.language._

import ValueRangeQueryApi._

import scala.collection.mutable

case class Seed(interval: Interval, closed: Boolean)

object InterproceduralVRA {

  val closureCap = 100

  var assumeClosedProgram: Boolean = false

  private lazy val addressTakenMethodNames: Set[String] =
    cpg.methodRef
      .filterNot(_.astParent.isInstanceOf[io.shiftleft.codepropertygraph.generated.nodes.Block])
      .methodFullName
      .toSet

  def isClosed(m: Method): Boolean =
    !m.isExternal &&
      (assumeClosedProgram || m.modifier.modifierType.toSet.contains("STATIC")) &&
      m.callIn.size <= closureCap &&
      !addressTakenMethodNames.contains(m.fullName)

  private def seedForParam(callSites: List[Call], paramIndex: Int): Option[Interval] = {
    val argIntervals = callSites.flatMap { call =>
      call.argument.l.collectFirst {
        case e: Expression if e.argumentIndex == paramIndex => e.valueRange
      }
    }
    if (argIntervals.isEmpty) None
    else Some(argIntervals.reduce(_.join(_)))
  }

  def computeSeeds(m: Method): Map[String, Seed] = {
    val callSites = m.callIn.l
    if (callSites.isEmpty) Map.empty
    else {
      val closed = isClosed(m)
      m.parameter.l.flatMap { p =>
        seedForParam(callSites, p.index).map(interval => p.name -> Seed(interval, closed))
      }.toMap
    }
  }

  def run(cpg: Cpg): Unit = new InterproceduralVRACpgPass(cpg).createAndApply()
}

class InterproceduralVRACpgPass(cpg: Cpg) extends ForkJoinParallelCpgPass[Method](cpg) {
  override def generateParts(): Array[Method] = cpg.method.toArray

  override def runOnPart(builder: DiffGraphBuilder, method: Method): Unit = {
    val _ = builder
    val seeds = InterproceduralVRA.computeSeeds(method)
    if (seeds.nonEmpty) {
      val initialState: IntraproceduralVRA.VarState = seeds.map { case (name, seed) => name -> seed.interval }
      val states = IntraproceduralVRA.analyzeMethod(method, initialState)
      InterproceduralVRAResults.store(method.id(), states, seeds)
    }
  }
}

object InterproceduralVRAResults {
  private val perMethod     = mutable.Map.empty[Long, Map[Long, IntraproceduralVRA.VarState]]
  private val seedsByMethod = mutable.Map.empty[Long, Map[String, Seed]]

  def store(methodId: Long, states: Map[Long, IntraproceduralVRA.VarState], seeds: Map[String, Seed]): Unit = {
    perMethod(methodId) = states
    seedsByMethod(methodId) = seeds
  }

  def clear(): Unit = {
    perMethod.clear()
    seedsByMethod.clear()
  }

  private def inStateOf(node: CfgNode): IntraproceduralVRA.VarState = {
    val methodStates = Option(node.method).map(m => perMethod.getOrElse(m.id(), Map.empty)).getOrElse(Map.empty)
    val preds        = node.cfgPrev.l
    if (preds.isEmpty) Map.empty
    else
      preds
        .map { pred =>
          val predOut = methodStates.getOrElse(pred.id(), Map.empty)
          pred match {
            case cond: Call if IntraproceduralVRA.isSupportedBranchCondition(cond) =>
              IntraproceduralVRA.branchTakenFor(cond, node) match {
                case Some(taken) => IntraproceduralVRA.narrowForCondition(cond, predOut, taken)
                case None        => predOut
              }
            case _ => predOut
          }
        }
        .reduceOption((a, b) =>
          (a.keySet ++ b.keySet)
            .map(k => k -> a.getOrElse(k, Interval.Top).join(b.getOrElse(k, Interval.Top)))
            .toMap
        )
        .getOrElse(Map.empty)
  }

  def valueRangeCrossFn(expr: Expression): Interval =
    IntraproceduralVRA.evalExpr(expr, inStateOf(expr))

  def valueRangeCrossFnClosed(expr: Expression): Option[Interval] = {
    val allClosed = Option(expr.method).exists(m =>
      seedsByMethod.get(m.id()).exists(seeds => seeds.nonEmpty && seeds.values.forall(_.closed)))
    if (allClosed) Some(valueRangeCrossFn(expr)) else None
  }
}

object InterproceduralVRAQueryApi {
  implicit class ExpressionInterprocVRAExt(expr: Expression) {
    def valueRangeCrossFn: Interval = InterproceduralVRAResults.valueRangeCrossFn(expr)
    def valueRangeCrossFnClosed: Option[Interval] = InterproceduralVRAResults.valueRangeCrossFnClosed(expr)
  }
}
