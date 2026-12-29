package io.joern.vishap.taintsummary

import io.shiftleft.codepropertygraph.generated.nodes.{Call, Expression, Identifier, Method}
import io.shiftleft.semanticcpg.language._

import scala.collection.mutable

case class MethodTaintSummary(selfTaintedReturn: Boolean, selfTaintedParamPositions: Set[Int])

object InterproceduralTaintSummary {
  private val cache = mutable.Map.empty[Long, MethodTaintSummary]

  def clear(): Unit = cache.clear()

  def computeSummary(m: Method, locallyTaintedNames: Set[String]): MethodTaintSummary =
    cache.getOrElseUpdate(
      m.id(), {
        if (locallyTaintedNames.isEmpty) MethodTaintSummary(selfTaintedReturn = false, Set.empty)
        else {
          val returnExprs = m.methodReturn.toReturn.astChildren.l.collect { case e: Expression => e }
          val selfTaintedReturn = returnExprs.exists {
            case i: Identifier => locallyTaintedNames.contains(i.name)
            case _             => false
          }
          val taintedParams = m.parameter.l.filter(p => locallyTaintedNames.contains(p.name)).map(_.index).toSet
          MethodTaintSummary(selfTaintedReturn, taintedParams)
        }
      }
    )

  def relayedTaintAtCallSite(call: Call, summary: MethodTaintSummary): List[Expression] = {
    val fromReturn: List[Expression] = if (summary.selfTaintedReturn) List(call) else Nil
    val fromParams = call.argument.l.collect {
      case arg: Expression if summary.selfTaintedParamPositions.contains(arg.argumentIndex) => arg
    }
    fromReturn ++ fromParams
  }
}
