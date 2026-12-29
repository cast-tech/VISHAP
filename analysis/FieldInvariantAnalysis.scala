object FieldInvariantAnalysis {

  import io.shiftleft.codepropertygraph.generated.nodes.{Call, CfgNode, Identifier, Method}
  import io.shiftleft.semanticcpg.language._

  private def fieldWriteNodeIds(m: Method, paramName: String, fieldName: String): Set[Long] =
    m.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
      a.argument.l.headOption.collect {
        case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
          fa.argument.l match {
            case List(base: Identifier, field) if base.name == paramName && field.code == fieldName => Some(a.id())
            case _ => None
          }
      }.flatten
    }.toSet

  private val fieldAlwaysWrittenMemo = scala.collection.mutable.Map.empty[(Long, Int, String), Boolean]

  def fieldAlwaysWrittenInMethod(m: Method, paramIndex: Int, fieldName: String): Boolean =
    fieldAlwaysWrittenMemo.getOrElseUpdate((m.id(), paramIndex, fieldName), {
      m.parameter.index(paramIndex).l.headOption.exists { p =>
        val factIds = fieldWriteNodeIds(m, p.name, fieldName)
        factIds.nonEmpty && ReachabilityWithInvariant.establishedOnAllPathsWithFallback(m.methodReturn, factIds)
      }
    })

  def fieldInvariantHoldsAtCallSite(call: Call, argIdx: Int, fieldName: String, resolvedCallees: Call => List[Method]): Boolean = {
    val callees = resolvedCallees(call)
    callees.nonEmpty && callees.forall(callee => fieldAlwaysWrittenInMethod(callee, argIdx, fieldName))
  }

  private def isSetterCallEstablishing(call: Call, baseName: String, fieldName: String, resolvedCallees: Call => List[Method]): Boolean =
    call.argument.l.exists {
      case addr: Call if addr.name == "<operator>.addressOf" =>
        addr.argument.l.headOption.exists { case i: Identifier => i.name == baseName; case _ => false } &&
          fieldInvariantHoldsAtCallSite(call, addr.argumentIndex, fieldName, resolvedCallees)
      case _ => false
    }

  def fieldEstablishedBeforeRead(readSite: CfgNode, baseName: String, fieldName: String, resolvedCallees: Call => List[Method]): Boolean = {
    val m = readSite.method
    val directWrites = fieldWriteNodeIds(m, baseName, fieldName)
    val setterCalls = m.ast.isCall.l.filter(c => isSetterCallEstablishing(c, baseName, fieldName, resolvedCallees)).map(_.id()).toSet
    val factIds = directWrites ++ setterCalls
    factIds.nonEmpty && ReachabilityWithInvariant.establishedOnAllPathsWithFallback(readSite, factIds)
  }
}
