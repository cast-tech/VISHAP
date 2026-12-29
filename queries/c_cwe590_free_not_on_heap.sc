// CWE-590: free of memory not on the heap.
import io.shiftleft.codepropertygraph.generated.nodes.{Call, ControlStructure, Expression, Identifier, Local, Method}
import CheckerCommon._

val stackAllocNames = Set("alloca", "_alloca", "ALLOCA")

def isStackLocal(identName: String, m: Method): Boolean = m.local.name(identName).nonEmpty

def isFirstDeclaredMember(fieldName: String, baseTypeFullName: String): Boolean = {
  val stripped = baseTypeFullName.replace("*", "").trim
  cpg.typeDecl.filter(_.fullName == stripped).headOption.exists { td =>
    td.member.l.sortBy(_.order).headOption.exists(_.name == fieldName)
  }
}
def baseTypeFullNameOf(e: Expression): Option[String] = e match {
  case i: Identifier => Some(i.typeFullName)
  case c: Call        => Some(c.typeFullName)
  case _               => None
}
def isFieldOrIndexAccess(e: Expression): Boolean = e match {
  case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
    val args = c.argument.l
    !(for {
      base <- args.headOption
      baseType <- baseTypeFullNameOf(base)
      field <- args.drop(1).headOption
    } yield isFirstDeclaredMember(field.code, baseType)).getOrElse(false)
  case c: Call => c.name == "<operator>.indirectIndexAccess"
  case _ => false
}

def resolvesToStackAddress(identName: String, m: Method, beforeLine: Int, depth: Int = 0): Boolean = {
  if (depth > 15) false
  else if (m.local.name(identName).typeFullName.l match {
    case Nil => false
    case types => types.forall(_.contains("["))
  }) true
  else {
    val assigns = m.ast.isCall.name("<operator>.assignment").l.filter { a =>
      a.argument.l.headOption.exists(t => t.isInstanceOf[Identifier] && t.code == identName) &&
        a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
    }
    assigns.lastOption match {
      case Some(a) =>
        a.argument.l.drop(1).headOption.exists {
          case addr: Call if addr.name == "<operator>.addressOf" =>
            addr.argument.l.headOption.exists {
              case i: Identifier => isStackLocal(i.name, m)
              case e: Expression if isFieldOrIndexAccess(e) => true
              case _ => false
            }
          case allocaCall: Call if stackAllocNames.contains(allocaCall.name) => true
          case placementNew: Call if placementNew.name == "<operator>.new" && placementNew.argument.l.size >= 2 =>
            placementNew.argument.l.drop(1).headOption.exists {
              case i: Identifier => isStackLocal(i.name, m)
              case _ => false
            }
          case castCall: Call if castCall.name == "<operator>.cast" =>
            castCall.argument.l.drop(1).headOption.exists {
              case allocaCall: Call => stackAllocNames.contains(allocaCall.name)
              case _ => false
            }
          case rhsIdent: Identifier =>
            resolvesToStackAddress(rhsIdent.name, m, a.lineNumber.getOrElse(beforeLine), depth + 1)
          case _ => false
        }
      case None =>
        m.local.name(identName).typeFullName.l.headOption.exists(_.contains("["))
    }
  }
}

def isWrapperFree(free: Call): Boolean =
  free.name == "av_free" || free.name == "OPENSSL_free" || free.name == "CRYPTO_free" ||
    resolvedCallees(free).exists(isPassThroughFreeWrapper)

def isIdentityGuardedAt(node: AstNode, identName: String): Boolean = {
  var current: io.shiftleft.codepropertygraph.generated.nodes.AstNode = node
  var steps = 0
  var found = false
  while (!found && steps < 30) {
    steps += 1
    current.astParent match {
      case cs: ControlStructure =>
        if (cs.whenTrue.ast.id.toSet.contains(node.id())) {
          found = cs.condition.ast.isCall.name("<operator>.indirectFieldAccess").l.exists(fa =>
            fa.argument.l.headOption.exists { case a: Identifier => a.name == identName; case _ => false }) ||
          cs.condition.ast.isCall.name("<operator>.notEquals").l.exists { neq =>
            val args = neq.argument.l
            args.exists { case a: Identifier => a.name == identName; case _ => false } &&
              args.exists {
                case a: Identifier => a.name != identName && a.name != "NULL"
                case _ => false
              }
          }
        }
        current = cs
      case _: Method => steps = 30
      case parent: io.shiftleft.codepropertygraph.generated.nodes.AstNode => current = parent
    }
  }
  found
}

def isPointerIdentityGuarded(free: Call): Boolean = arg1(free) match {
  case Some(ident: Identifier) => isIdentityGuardedAt(free, ident.name)
  case _ => false
}

def isPassThroughFreeWrapper(callee: Method): Boolean =
  !callee.isExternal && callee.parameter.size == 1 && {
    val paramName = callee.parameter.head.name
    callee.ast.isCall.filter(c => c.name == "free" || c.name == "<operator>.delete" ||
      Set("av_free", "OPENSSL_free", "CRYPTO_free").contains(c.name)).l
      .exists(_.argument.l.headOption.exists { case i: Identifier => i.name == paramName; case _ => false })
  }

lazy val wrapperReleaseCalls: List[Call] =
  cpg.call.l.filter(c => resolvedCallees(c).exists(isPassThroughFreeWrapper))

val releaseCalls = (cpg.call.name("free", "<operator>.delete").l ++
  cpg.call.name("av_free", "OPENSSL_free", "CRYPTO_free").l.filterNot(isPointerIdentityGuarded) ++
  wrapperReleaseCalls.filterNot(isPointerIdentityGuarded)).l

import PointsToQueryApi._
new PointsToCpgPass(cpg).createAndApply()

val paramTracesToStackAddressMemo = scala.collection.mutable.Map.empty[(Long, Int), Boolean]
def paramTracesToStackAddress(m: Method, idx: Int, depth: Int): Boolean =
  if (depth > 4) false
  else paramTracesToStackAddressMemo.getOrElseUpdate((m.id(), idx), {
    val callSites = callSitesIntoIncludingDeclOnlySiblings(m) ++ virtualDispatchCallSitesInto(m)
    callSites.exists { call =>
      call.argument.l.find(_.argumentIndex == idx).exists {
        case callerArg: Identifier =>
          (!isIdentityGuardedAt(call, callerArg.name) && resolvesToStackAddress(callerArg.name, call.method, call.lineNumber.getOrElse(Int.MaxValue))) ||
            call.method.parameter.name(callerArg.name).index.headOption.exists { callerIdx =>
              paramTracesToStackAddress(call.method, callerIdx, depth + 1)
            }
        case callerArg: Call if callerArg.name == "<operator>.addressOf" =>
          callerArg.argument.l.headOption.exists {
            case i: Identifier => isStackLocal(i.name, call.method)
            case e: Expression if isFieldOrIndexAccess(e) => true
            case _ => false
          }
        case _ => false
      }
    }
  })

lazy val crossFnFlaggedFreeIds: Set[Long] = releaseCalls.flatMap { free =>
  arg1(free) match {
    case Some(ident: Identifier) if free.method.parameter.name(ident.name).nonEmpty =>
      free.method.parameter.name(ident.name).index.headOption.toList.flatMap { idx =>
        if (paramTracesToStackAddress(free.method, idx, depth = 0)) List(free.id()) else Nil
      }
    case _ => Nil
  }
}.toSet

def calleeReturnsStackAddress(identName: String, m: Method, beforeLine: Int): Boolean =
  m.ast.isCall.filter(_.name == "<operator>.assignment").l
    .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false })
    .filter(_.lineNumber.getOrElse(Int.MaxValue) < beforeLine)
    .sortBy(_.lineNumber.getOrElse(Int.MaxValue)).lastOption
    .flatMap(_.argument.l.drop(1).headOption)
    .collect { case callExpr: Call => callExpr }
    .exists(callExpr => FunctionSummaryQueryApi.summaryAtCallSite(callExpr).returnsStackAddress)

FunctionSummaryCpgPass.run(cpg)

lazy val globalWritesByNameType: Map[(String, String), List[(Method, String, Int)]] =
  cpg.call.name("<operator>.assignment").l.flatMap { a2 =>
    a2.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }.flatMap { globalIdent =>
      a2.argument.l.drop(1).headOption.collect { case wi: Identifier => wi }.map { writerRhsIdent =>
        ((globalIdent.name, globalIdent.typeFullName), (a2.method, writerRhsIdent.name, a2.lineNumber.getOrElse(Int.MaxValue)))
      }
    }
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

lazy val globalRelayFlaggedFreeIds: Set[Long] = releaseCalls.flatMap { free =>
  arg1(free) match {
    case Some(ident: Identifier) =>
      val m = free.method
      val freeLine = free.lineNumber.getOrElse(Int.MaxValue)
      val assigns = m.ast.isCall.name("<operator>.assignment").l.filter { a =>
        a.argument.l.headOption.exists { case i: Identifier => i.name == ident.name; case _ => false } &&
          a.lineNumber.getOrElse(Int.MaxValue) < freeLine
      }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
      val globalIdentOpt = assigns.lastOption.flatMap(_.argument.l.drop(1).headOption).collect {
        case gi: Identifier if gi.code.startsWith("<global> ") => gi
      }
      globalIdentOpt.toList.flatMap { globalIdent =>
        val writerFlagged = globalWritesByNameType.getOrElse((globalIdent.name, globalIdent.typeFullName), Nil).exists {
          case (writerMethod, writerRhsName, writerLine) => resolvesToStackAddress(writerRhsName, writerMethod, writerLine)
        }
        if (writerFlagged) List(free.id()) else Nil
      }
    case _ => Nil
  }
}.toSet

import CheckerDSL._

val emitter = new Emitter("__VISHAP_OUT_FILE__")
releaseCalls.foreach { free =>
  val freeLine = free.lineNumber.getOrElse(-1)
  val flagged: Boolean = crossFnFlaggedFreeIds.contains(free.id()) || globalRelayFlaggedFreeIds.contains(free.id()) || (arg1(free) match {
    case Some(addr: Call) if addr.name == "<operator>.addressOf" =>
      addr.argument.l.headOption.exists {
        case i: Identifier => isStackLocal(i.name, free.method)
        case e: Expression if isFieldOrIndexAccess(e) => true
        case _ => false
      }
    case Some(ident: Identifier) =>
      if (isWrapperFree(free))
        resolvesToStackAddress(ident.name, free.method, freeLine) &&
          !free.method.local.name(ident.name).typeFullName.l.headOption.exists(_.contains("(*"))
      else
        resolvesToStackAddress(ident.name, free.method, freeLine) ||
          PointsToResults.pointeeLocations(ident).exists(PointsToResults.isArrayLocation) ||
          calleeReturnsStackAddress(ident.name, free.method, freeLine)
    case _ => false
  })
  if (flagged) {
    val step = FlowStep.ofWidened(free, free.method)
    emitter.emit(High, List(step), Some("free() argument resolves to the address of a stack-local variable, never a valid heap pointer"))
  }
}
emitter.close()
