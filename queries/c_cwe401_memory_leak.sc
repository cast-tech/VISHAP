// CWE-401: missing release of memory after effective lifetime (memory leak).
import CheckerCommon._
import CheckerDSL._

def freeFamilyCalls: List[Call] = cpg.call.l.filter(c =>
  c.name == "<operator>.delete" || (c.name.toLowerCase.contains("free") && c.callee.l.forall(_.isExternal)))
def freesVar(varUses: List[io.shiftleft.codepropertygraph.generated.nodes.Expression]): Boolean = {
  val freeSink = freeFamilyCalls.flatMap(arg1)
  freeSink.reachableByFlows(varUses).l.nonEmpty
}

def isGlobalRef(i: io.shiftleft.codepropertygraph.generated.nodes.Identifier): Boolean = i.code.startsWith("<global> ")

lazy val globalReadersByNameType: Map[(String, String), List[(io.shiftleft.codepropertygraph.generated.nodes.Method, String)]] =
  cpg.call.name("<operator>.assignment").l.flatMap { a2 =>
    a2.argument.l.drop(1).headOption.collect { case i: Identifier if isGlobalRef(i) => i }.flatMap { globalIdent =>
      a2.argument.l.headOption.collect { case ri: Identifier => ri.name }.map { readerVarName =>
        ((globalIdent.name, globalIdent.typeFullName), (a2.method, readerVarName))
      }
    }
  }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

val allocSites = cpg.call.name("malloc", "calloc", "realloc", "strdup", "wcsdup", "<operator>.new").l

val freedTransitivelyMemo = scala.collection.mutable.Map.empty[(Long, String), Boolean]
def freedTransitively(m: Method, varName: String, depth: Int): Boolean =
  if (depth > 4) false
  else freedTransitivelyMemo.getOrElseUpdate((m.id(), varName), {
    val varUses = m.ast.isIdentifier.name(varName).l
    freesVar(varUses) || {
      val passedToCalls = varUses.flatMap(_.inCall.l).filter(c => c.name != "free" && (!c.name.startsWith("<operator>") || c.name == "<operator>.pointerCall")).l
      val directHop = passedToCalls.exists { call =>
        val args = call.argument.l
        val ourIds = varUses.map(_.id()).toSet
        val argIndexOpt = args.find(a => ourIds.contains(a.id())).map(_.argumentIndex)
        argIndexOpt.exists { idx =>
          (resolvedCallees(call) ++ resolvedVirtualCallee(call)).exists { callee =>
            val param = callee.parameter.index(idx).l
            param.nonEmpty && freedTransitively(callee, param.head.name, depth + 1)
          }
        }
      }
      directHop || addressOfHop(varUses)
    }
  })

def paramAliasNames(callee: Method, paramName: String): Set[String] =
  Set(paramName) ++ callee.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
    val rhs = a.argument.l.drop(1).headOption
    val rhsMatchesParam = rhs.exists {
      case i: Identifier => i.name == paramName
      case c: Call if c.name == "<operator>.cast" =>
        c.argument.l.drop(1).headOption.exists { case i: Identifier => i.name == paramName; case _ => false }
      case _ => false
    }
    if (rhsMatchesParam) a.argument.l.headOption.collect { case i: Identifier => i.name } else None
  }

lazy val addressOfFreedIdentIds: Set[Long] = {
  val perAddrCall: List[(Call, List[Call])] = cpg.call.name("<operator>.addressOf").l.flatMap { addrCall =>
    addrCall.inCall.l.filter(c => c.name != "free" && (!c.name.startsWith("<operator>") || c.name == "<operator>.pointerCall")).flatMap { outerCall =>
      (resolvedCallees(outerCall) ++ resolvedVirtualCallee(outerCall)).flatMap { callee =>
        callee.parameter.index(addrCall.argumentIndex).l.map { param =>
          val aliasNames = paramAliasNames(callee, param.name)
          val derefUses = callee.ast.isCall.name("<operator>.indirection").filter { c =>
            c.argument.l.headOption.exists { case i: Identifier => aliasNames.contains(i.name); case _ => false }
          }.l
          (addrCall, derefUses)
        }
      }
    }
  }
  val allDerefs = perAddrCall.flatMap(_._2)
  if (allDerefs.isEmpty) Set.empty[Long]
  else {
    val freeSink = freeFamilyCalls.flatMap(arg1)
    val reachedDerefIds = freeSink.reachableByFlows(allDerefs).l.flatMap(_.elements.headOption.map(_.id())).toSet
    perAddrCall.collect {
      case (addrCall, derefs) if derefs.exists(d => reachedDerefIds.contains(d.id())) =>
        addrCall.argument.l.headOption.collect { case i: Identifier => i.id() }
    }.flatten.toSet
  }
}

def addressOfHop(varUses: List[Identifier]): Boolean = {
  addressOfFreedIdentIds.nonEmpty && varUses.exists(v => addressOfFreedIdentIds.contains(v.id()))
}

val leaks = allocSites.flatMap { m =>
  val targetIdents = m.inAssignment.target.isIdentifier.name.l
  if (targetIdents.isEmpty) None
  else {
    val varName = targetIdents.last
    val sameVarUses = m.method.ast.isIdentifier.name(varName).l

    val directlyFreed = freedTransitively(m.method, varName, depth = 0)

    lazy val globalRelayFreed: Boolean = {
      val ourIds = sameVarUses.map(_.id()).toSet
      val globalWrites = m.method.ast.isCall.name("<operator>.assignment").l.flatMap { a =>
        val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if isGlobalRef(i) => i }
        val rhsIsOurVar = a.argument.l.drop(1).headOption.exists {
          case i: Identifier => ourIds.contains(i.id())
          case _ => false
        }
        if (rhsIsOurVar) lhsGlobalOpt else None
      }
      globalWrites.exists { globalIdent =>
        globalReadersByNameType.getOrElse((globalIdent.name, globalIdent.typeFullName), Nil).exists {
          case (readerMethod, readerVarName) => freesVar(readerMethod.ast.isIdentifier.name(readerVarName).l)
        }
      }
    }

    lazy val escapes: Boolean = {
      val ourIds = sameVarUses.map(_.id()).toSet
      val paramNames = m.method.parameter.name.toSet
      def baseIsParam(e: io.shiftleft.codepropertygraph.generated.nodes.Expression): Boolean = e match {
        case i: Identifier => paramNames.contains(i.name)
        case c: Call       => c.argument.l.headOption.exists(baseIsParam)
        case _             => false
      }
      m.method.ast.isCall.name("<operator>.assignment").l.exists { a =>
        val lhs = a.argument.l.headOption
        val rhsUnwrapped = a.argument.l.drop(1).headOption.map {
          case cast: Call if cast.name == "<operator>.cast" && cast.argument.l.size == 2 => cast.argument(2)
          case other => other
        }
        val rhsIsOurs = rhsUnwrapped.exists {
          case i: Identifier => ourIds.contains(i.id()); case _ => false
        }
        rhsIsOurs && lhs.exists {
          case c: Call if Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess",
                              "<operator>.indirection", "<operator>.indirectIndexAccess").contains(c.name) =>
            baseIsParam(c)
          case _ => false
        }
      }
    }

    lazy val returnEscapes: Boolean = {
      val ourIds = sameVarUses.map(_.id()).toSet
      val returnsOurs = m.method.ast.isReturn.l.exists { r =>
        r.astChildren.l.collectFirst { case e: Expression => e }.exists {
          case i: Identifier => ourIds.contains(i.id())
          case c: Call if c.name == "<operator>.cast" => c.argument.l.lastOption.exists { case i: Identifier => ourIds.contains(i.id()); case _ => false }
          case _ => false
        }
      }
      returnsOurs && {
        val sites = callSitesIntoIncludingDeclOnlySiblings(m.method)
        sites.isEmpty || sites.exists { site =>
          val parent = site.astParent
          parent match {
            case r: Return => true
            case a: Call if a.name == "<operator>.assignment" =>
              a.argument.l.headOption.exists {
                case t: Identifier => Option(site.method).exists(cm => freedTransitively(cm, t.name, depth = 1))
                case _ => true
              }
            case c: Call if c.name == "<operator>.cast" => true
            case _ => false
          }
        }
      }
    }

    if (directlyFreed || globalRelayFreed || escapes || returnEscapes) None else Some(m)
  }
}

def fieldAccessTarget(e: Expression): Option[(String, String)] = e match {
  case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
    c.argument.l match {
      case List(base: Identifier, field) => Some((base.name, field.code))
      case _ => None
    }
  case _ => None
}

val fieldAllocSites: List[(Call, String, String)] = allocSites.flatMap { m =>
  m.inAssignment.target.l.headOption.flatMap(fieldAccessTarget).flatMap {
    case (baseName, fieldName) =>
      if (m.method.parameter.name(baseName).nonEmpty) Some((m, baseName, fieldName)) else None
  }
}

def ownerKey(t: String): String =
  t.replace("*", "").replace("&", "").replaceAll("\\b(const|volatile|struct|class|union)\\b", "").trim
def isReleaseCallName(n: String): Boolean = {
  val l = n.toLowerCase
  n == "<operator>.delete" || l.contains("free") || l.contains("delete") || l.contains("destroy") || l.contains("release")
}
lazy val releasedFieldKeys: (Set[(String, String)], Set[String]) = {
  val typed = scala.collection.mutable.Set.empty[(String, String)]
  val byName = scala.collection.mutable.Set.empty[String]
  cpg.call.filter(c => isReleaseCallName(c.name)).l.foreach { c =>
    c.argument.l.foreach {
      case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
        val field = fa.argument.l.drop(1).headOption.map(_.code.trim).getOrElse("")
        byName += field
        fa.argument.l.headOption.collect { case b: Identifier => ownerKey(b.typeFullName) }.foreach(t => typed += ((t, field)))
      case i: Identifier if c.name == "<operator>.delete" =>
        Option(i.method).flatMap(m => Option(m.typeDecl).flatMap(_.headOption)).filter(_.member.name.l.contains(i.name))
          .foreach { td => typed += ((ownerKey(td.name), i.name)); byName += i.name }
      case _ => ()
    }
  }
  (typed.toSet, byName.toSet)
}
def fieldReleasedSomewhere(m: Call, baseName: String, fieldName: String): Boolean = {
  val baseType = m.method.parameter.nameExact(baseName).typeFullName.headOption.map(ownerKey).getOrElse("")
  if (baseType.nonEmpty && baseType != "ANY") releasedFieldKeys._1.contains((baseType, fieldName))
  else releasedFieldKeys._2.contains(fieldName)
}
val fieldLeaks: List[Call] = fieldAllocSites.flatMap { case (m, baseName, fieldName) =>
  val freedInFunction = m.method.ast.isCall.name("free", "<operator>.delete").l.exists { c =>
    arg1(c).flatMap(fieldAccessTarget).contains((baseName, fieldName))
  }
  if (freedInFunction || fieldReleasedSomewhere(m, baseName, fieldName)) None else Some(m)
}

def cleanTypeName(t: String): String = t.replace("*", "").replace("&", "").trim
def chainedFieldTarget(e: Expression): Option[(String, String)] = e match {
  case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
    c.argument.l match {
      case List(base: Identifier, field) => Some((cleanTypeName(base.typeFullName), field.code))
      case List(base: Call, field) =>
        resolveChainedFieldType(base).map(baseType => (cleanTypeName(baseType), field.code))
      case _ => None
    }
  case _ => None
}
def resolveChainedFieldType(e: Expression): Option[String] = e match {
  case i: Identifier => Some(i.typeFullName)
  case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
    c.argument.l match {
      case List(base: Expression, field) =>
        resolveChainedFieldType(base).flatMap { baseType =>
          val cleanBase = baseType.replace("*", "").replace("&", "").trim
          CapacityResolution.resolveStructTypeDecl(cleanBase).flatMap(_.member.name(field.code).typeFullName.l.headOption)
        }
      case _ => None
    }
  case _ => None
}

val stlSequenceContainerTypeMarkers = Set("std.vector", "std.deque", "std.list")
def isStlSequenceContainerType(typeFullName: String): Boolean =
  stlSequenceContainerTypeMarkers.contains(typeFullName.replace("&", "").trim)

lazy val ownershipProvenContainers: Set[(String, String)] =
  cpg.call.name("push_back", "emplace_back", "push_front", "emplace_front").l.flatMap { c =>
    val keyOpt = c.argument.l.headOption.flatMap(chainedFieldTarget)
    val ownsPointer = c.argument.l.drop(1).headOption.map(CapacityResolution.unwrapCast).exists {
      case a: Call => a.name == "<operator>.new" || a.name == "<operator>.alloc"
      case _ => false
    }
    if (ownsPointer) keyOpt else None
  }.toSet

val clearCalls: List[Call] = cpg.call.name("clear").l

val emitter = new Emitter("__VISHAP_OUT_FILE__")
def recordLeakAmbiguous(sinkLine: Int, identName: String, m: Method, question: String): (String, Int) = {
  LLMOracle.recordAmbiguous(sinkLine, identName, m, "memory_leak_safety", question)
  (identName, sinkLine)
}

def emitOwningContainerClearLeak(clearCall: Call): Unit = {
  val receiverOpt = clearCall.argument.l.headOption
  val keyOpt = receiverOpt.flatMap(r => resolveChainedFieldType(r).filter(isStlSequenceContainerType).flatMap(_ => chainedFieldTarget(r)))
  keyOpt.filter(ownershipProvenContainers.contains).foreach { case (structType, fieldName) =>
    val m = clearCall.method
    val clearLine = clearCall.lineNumber.getOrElse(Int.MaxValue)
    val freedElementInFunction = m.ast.isCall.name("free", "<operator>.delete").l.exists { d =>
      d.lineNumber.getOrElse(Int.MinValue) < clearLine
    }
    if (!freedElementInFunction) {
      val snippet = clearCall.astParent.code
      val step = FlowStep.ofWidened(clearCall, m).copy(code = snippet)
      val question = s"'$structType.$fieldName' (owns heap-allocated elements elsewhere in the corpus) is " +
        s"cleared via '${clearCall.code}' at line $clearLine with no delete/free of its elements found in this " +
        s"function - is this provably NOT a leak here, given everything in this function?"
      emitter.emitOracleGated(Medium, List(step), Some(
          s"'$structType.$fieldName' (owns heap-allocated elements elsewhere in the corpus) is cleared via '${clearCall.code}' with no delete/free of its elements found in this function"
        ), Map.empty, recordLeakAmbiguous(clearLine, s"$structType.$fieldName", m, question))
    }
  }
}

leaks.foreach { m =>
  val snippet = m.inAssignment.code.headOption.getOrElse(m.code)
  val step = FlowStep.ofWidened(m, m.method).copy(code = snippet)
  val varName = m.inAssignment.target.isIdentifier.name.l.lastOption.getOrElse("?")
  val sinkLine = m.lineNumber.getOrElse(Int.MaxValue)
  val question = s"'$varName' is allocated here at line $sinkLine with no free/delete, escape (return/output-" +
    s"param/global-store), or ownership transfer this checker's own structural scan recognizes anywhere in " +
    s"this function - is '$varName' provably NOT leaked here, through some other mechanism visible in this " +
    s"function, given everything in it?"
  emitter.emitOracleGated(Medium, List(step), None, Map.empty, recordLeakAmbiguous(sinkLine, varName, m.method, question))
}
fieldLeaks.foreach { m =>
  val snippet = m.inAssignment.code.headOption.getOrElse(m.code)
  val step = FlowStep.ofWidened(m, m.method).copy(code = snippet)
  val varName = m.inAssignment.target.isIdentifier.name.l.headOption.getOrElse("?")
  val sinkLine = m.lineNumber.getOrElse(Int.MaxValue)
  val question = s"'$varName' is allocated here at line $sinkLine (assigned into a struct field) with no " +
    s"free/delete this checker's own structural scan recognizes anywhere in this function - is '$varName' " +
    s"provably NOT leaked here, given everything in this function?"
  emitter.emitOracleGated(Medium, List(step), None, Map.empty, recordLeakAmbiguous(sinkLine, varName, m.method, question))
}
clearCalls.foreach(emitOwningContainerClearLeak)
import scala.util.Try
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, CfgNode, ControlStructure, Return}

val kernelAllocators = Set("malloc", "calloc", "strdup", "wcsdup", "kzalloc", "kmalloc", "kcalloc", "kmalloc_array", "kvzalloc", "kvmalloc", "kvcalloc", "kstrdup", "g_malloc", "g_malloc0", "safe_malloc", "safe_calloc", "xmalloc", "xcalloc", "nlmsg_new", "genlmsg_new", "alloc_skb", "dev_alloc_skb", "__dev_alloc_skb", "netdev_alloc_skb", "ieee80211_alloc_hw", "nfp_reprs_alloc", "nfp_repr_alloc", "nfp_port_alloc")
val leakFieldAccessOps = Set("<operator>.fieldAccess", "<operator>.indirectFieldAccess")

def leakAstParentOf(n: AstNode): Option[AstNode] = Try(n.astParent.asInstanceOf[AstNode]).toOption.flatMap(Option(_))
def leakAncestorsOf(n: AstNode): List[AstNode] = {
  val buf = scala.collection.mutable.ListBuffer[AstNode]()
  var p = leakAstParentOf(n)
  while (p.isDefined && buf.size < 64) { buf += p.get; p = leakAstParentOf(p.get) }
  buf.toList
}

def leakMatchesTarget(e: AstNode, v: String): Boolean = e match {
  case i: Identifier => i.name == v
  case fc: Call if leakFieldAccessOps.contains(fc.name) => fc.code == v
  case _ => false
}

def leakIsReleaseOf(c: Call, v: String): Boolean =
  c.name.toLowerCase.contains("free") && c.argument.l.exists(a => leakMatchesTarget(a, v))

def leakIsValueOf(e: AstNode, v: String): Boolean = e match {
  case c: Call if c.name == "<operator>.cast" || c.name == "<operator>.addressOf" =>
    c.argument.l.lastOption.exists(leakIsValueOf(_, v))
  case other => leakMatchesTarget(other, v)
}

def leakEscapesVia(a: Call, v: String): Boolean =
  a.argument.l.headOption.exists { case lc: Call => leakFieldAccessOps.contains(lc.name) || lc.name == "<operator>.indirection"; case _ => false } &&
    a.argument.l.drop(1).headOption.exists(leakIsValueOf(_, v))

def leakIsNullCheckOn(e: AstNode, v: String): Boolean = e match {
  case c: Call if c.name == "<operator>.logicalNot" => c.argument.l.headOption.exists(leakIsValueOf(_, v))
  case c: Call if c.name == "<operator>.equals" || c.name == "<operator>.notEquals" => c.argument.l.exists(leakIsValueOf(_, v))
  case c: Call if c.name == "<operator>.logicalAnd" || c.name == "<operator>.logicalOr" => c.argument.l.exists(leakIsNullCheckOn(_, v))
  case _ => false
}

def leakGuardedByNullCheckOn(r: Return, v: String): Boolean =
  leakAncestorsOf(r).exists {
    case cs: ControlStructure if cs.controlStructureType == "IF" =>
      cs.astChildren.l.sortBy(_.order).headOption.exists(leakIsNullCheckOn(_, v))
    case _ => false
  }

def leakReportSiteFor(r: Return): AstNode = {
  var cur: CfgNode = r
  var steps = 0
  var reportAt: AstNode = r
  var done = false
  while (!done && steps < 20) {
    val prevs = cur.cfgPrev.l
    val next = prevs.collectFirst { case cs: ControlStructure if cs.code.trim.startsWith("break") || cs.code.trim.startsWith("continue") => cs }
      .orElse(prevs.headOption)
    next match {
      case Some(cs: ControlStructure) if cs.code.trim.startsWith("break") || cs.code.trim.startsWith("continue") =>
        reportAt = cs; done = true
      case Some(p) => cur = p
      case None => done = true
    }
    steps += 1
  }
  reportAt
}

def leakingReturnFor(alloc: Call, v: String): Option[(Return, AstNode)] = {
  val seen = scala.collection.mutable.HashSet[Long]()
  val queue = scala.collection.mutable.Queue[CfgNode]()
  alloc.cfgNext.l.foreach { case c: CfgNode => queue += c; case _ => }
  var found: Option[Return] = None
  var steps = 0
  while (queue.nonEmpty && found.isEmpty && steps < 5000) {
    val n = queue.dequeue()
    steps += 1
    if (seen.add(n.id)) {
      n match {
        case c: Call if leakIsReleaseOf(c, v) => ()
        case c: Call if c.name == "<operator>.assignment" && leakEscapesVia(c, v) => ()
        case r: Return =>
          if (!r.astChildren.l.collect { case e: io.shiftleft.codepropertygraph.generated.nodes.Expression => e }.exists(leakIsValueOf(_, v)) && !leakGuardedByNullCheckOn(r, v)) found = Some(r)
        case _ => n.cfgNext.l.foreach { case s: CfgNode => queue += s; case _ => }
      }
    }
  }
  found.map(r => (r, leakReportSiteFor(r)))
}

lazy val wrapperAllocatorNames: Set[String] = {
  val direct = Set("malloc", "calloc", "realloc", "strdup", "wcsdup", "g_malloc", "g_malloc0",
    "safe_malloc", "safe_calloc", "xmalloc", "xcalloc") ++ kernelAllocators ++ Set("<operator>.new")
  cpg.method.filterNot(_.isExternal).l.filter { m =>
    m.ast.isReturn.l.exists { r =>
      r.astChildren.l.collect { case c: Call => c }.exists(c => direct.contains(c.name))
    }
  }.map(_.name).toSet
}

cpg.call.l.filter(c => kernelAllocators.contains(c.name) || wrapperAllocatorNames.contains(c.name)).foreach { a =>
  val assignAncestors = a.inAssignment.l.filter(_.name == "<operator>.assignment")
  assignAncestors.lastOption
    .flatMap(_.argument.l.headOption).collect {
      case i: Identifier => i.name
      case fc: Call if leakFieldAccessOps.contains(fc.name) => fc.code
    }
    .foreach { v =>
      leakingReturnFor(a, v).foreach { case (r, reportAt) =>
        val summary = s"'$v' allocated by '${a.name}' at line ${a.lineNumber.getOrElse(-1)} is not released on the return at line ${r.lineNumber.getOrElse(-1)}"
        val reportLine = reportAt.lineNumber.getOrElse(Int.MaxValue)
        val question = s"'$v' allocated by '${a.name}' at line ${a.lineNumber.getOrElse(-1)} is not released on " +
          s"the return at line ${r.lineNumber.getOrElse(-1)}, by this checker's own structural check - is '$v' " +
          s"provably NOT leaked on this return path, given everything in this function?"
        emitter.emitOracleGated(Medium, List(FlowStep.ofWidened(reportAt, a.method)), Some(summary), Map.empty, recordLeakAmbiguous(reportLine, v, a.method, question))
      }
    }
}

emitter.close()
LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
