package io.joern.vishap.common

import io.shiftleft.codepropertygraph.generated.nodes.{Call, CfgNode, Expression, Identifier, Literal, Method, MethodParameterIn, MethodRef}
import io.shiftleft.semanticcpg.language._

object CheckerCommon {

  def esc(s: String): String = {
    val sb = new StringBuilder(s.length + 16)
    var i = 0
    while (i < s.length) {
      s.charAt(i) match {
        case '\\' => sb.append("\\\\")
        case '"'  => sb.append("\\\"")
        case '\n' => sb.append("\\n")
        case '\r' => ()
        case '\t' => sb.append("\\t")
        case '\b' => sb.append("\\b")
        case '\f' => sb.append("\\f")
        case c if c < ' ' => sb.append(f"\\u${c.toInt}%04x")
        case c => sb.append(c)
      }
      i += 1
    }
    sb.toString
  }

  def isAssignTarget(c: Call): Boolean = c.astParent match {
    case p: Call if p.name == "<operator>.assignment" => c.argumentIndex == 1
    case _ => false
  }

  def arg1(c: Call): Option[Expression] = {
    val args = c.argument.l
    if (c.name == "free" || c.name == "<operator>.delete" || args.size <= 1) args.headOption
    else args.lastOption
  }

  def isInsideAssertLikeCall(e: Expression): Boolean = {
    var current: io.shiftleft.codepropertygraph.generated.nodes.AstNode = e
    var steps = 0
    var found = false
    while (!found && steps < 8) {
      steps += 1
      scala.util.Try(current.astParent).toOption match {
        case Some(c: Call) if c.name.toLowerCase.contains("assert") => found = true
        case Some(c: Call)                                          => current = c
        case _                                                      => steps = 8
      }
    }
    found
  }

  def matchesIdent(e: Expression, name: String): Boolean = e match {
    case i: Identifier => i.name == name
    case _ => false
  }

  def indexReassignedBetween(m: Method, identName: String, afterLine: Int, beforeLine: Int): Boolean =
    m.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { asn =>
      val line = asn.lineNumber.getOrElse(Int.MinValue)
      line > afterLine && line < beforeLine &&
        scala.util.Try(asn.argument(1)).toOption.exists {
          case i: Identifier => i.name == identName
          case _ => false
        }
    }

  def bufferBaseName(e: Expression): Option[String] = e match {
    case i: Identifier => Some(i.name)
    case c: Call if c.name == "<operator>.cast" => c.argument.l.drop(1).headOption.flatMap(bufferBaseName)
    case c: Call if c.name == "<operator>.addition" && c.argument.l.size == 2 =>
      c.argument(1) match {
        case i: Identifier => Some(i.name)
        case _ => c.argument(2) match { case i: Identifier => Some(i.name); case _ => None }
      }
    case _ => None
  }

  def bufferBaseIdentifier(e: Expression): Option[Identifier] = e match {
    case i: Identifier => Some(i)
    case c: Call if c.name == "<operator>.cast" => c.argument.l.drop(1).headOption.flatMap(bufferBaseIdentifier)
    case c: Call if c.name == "<operator>.addition" && c.argument.l.size == 2 =>
      c.argument(1) match {
        case i: Identifier => Some(i)
        case _ => c.argument(2) match { case i: Identifier => Some(i); case _ => None }
      }
    case _ => None
  }

  def pathToJson(f: io.joern.dataflowengineoss.language.Path): String = {
    val elems = f.elements.l
    val stepsJson = elems.map { e =>
      val file = e.file.name.headOption.getOrElse("?")
      val line = e.lineNumber.getOrElse(-1)
      val methodName = e.start.repeat(_.astParent)(_.until(_.isMethod)).isMethod.name.headOption.getOrElse("?")
      s"""{"file":"${esc(file)}","line_start":$line,"line_end":$line,"method":"${esc(methodName)}","code_snippet":"${esc(e.code)}"}"""
    }.mkString(",")
    val srcElem = elems.head
    val sinkElem = elems.last
    s"""{
       |"source_file":"${esc(srcElem.file.name.headOption.getOrElse("?"))}",
       |"source_line":${srcElem.lineNumber.getOrElse(-1)},
       |"sink_file":"${esc(sinkElem.file.name.headOption.getOrElse("?"))}",
       |"sink_line":${sinkElem.lineNumber.getOrElse(-1)},
       |"flow":[$stepsJson]
       |}""".stripMargin.replace("\n", "")
  }

  val externalInputFunctionNames: Set[String] =
    Set("rand", "RAND32", "RAND64", "getenv", "fgets", "fgetws", "fscanf", "recv")

  def touchesExternalInputSource(identName: String, m: Method, beforeLine: Int): Boolean = {
    val assigns = m.ast.isCall.filter(_.name == "<operator>.assignment").l.filter { a =>
      a.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false } &&
        a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
    }
    assigns.exists(_.argument.l.drop(1).headOption.exists(_.ast.isCall.name(externalInputFunctionNames.toSeq*).nonEmpty))
  }

  def adaptiveThreshold: Int = 30000
  var wideOpenTaintSources: Boolean = false
  def useWideOpenSources: Boolean = wideOpenTaintSources && totalParameterCount <= adaptiveThreshold
  def closureCap: Int = 100

  var relayCallDepthCap: Option[Int] = None

  var mainPassSinkChunk: Option[Int] = None

  var mainPassCallDepthCap: Option[Int] = None

  var discoverLog: Option[String] = None

  lazy val totalParameterCount: Int = cpg.method.parameter.size

  def reassignedBefore(m: Method, identName: String, fromLine: Int, target: CfgNode): Boolean =
    m.ast.isCall.l.exists { a =>
      a.lineNumber.getOrElse(Int.MinValue) > fromLine &&
        a.dominates.l.exists(_.id() == target.id()) &&
        (
          (a.name == "<operator>.assignment" &&
            a.argument.l.headOption.exists(t => t.isInstanceOf[Identifier] && t.asInstanceOf[Identifier].name == identName)) ||
          a.argument.l.exists {
            case addr: Call if addr.name == "<operator>.addressOf" =>
              addr.argument.l.headOption.exists(t => t.isInstanceOf[Identifier] && t.asInstanceOf[Identifier].name == identName)
            case _ => false
          }
        )
    }

  def cfgReachesAvoidingReassign(identName: String, from: CfgNode, to: CfgNode): Boolean = {
    def isTarget(e: Expression) = e match { case t: Identifier => t.name == identName; case _ => false }
    def isReassign(n: CfgNode): Boolean =
      n.ast.isCall.filter(_.name == "<operator>.assignment").exists(a => a.argument.l.headOption.exists(isTarget)) ||
        n.ast.isCall.exists(a => a.argument.l.exists {
          case addr: Call if addr.name == "<operator>.addressOf" => addr.argument.l.headOption.exists(isTarget)
          case _ => false
        })
    if (from.id() == to.id()) true
    else {
      val seen = scala.collection.mutable.Set[Long](from.id())
      var frontier: List[CfgNode] = List(from)
      var steps = 0
      var reached = false
      while (frontier.nonEmpty && steps < 500 && !reached) {
        val next = frontier.flatMap(_.cfgNext.l).filter(n => seen.add(n.id()))
        if (next.exists(_.id() == to.id())) reached = true
        frontier = next.filterNot(isReassign)
        steps += 1
      }
      reached
    }
  }

  def cfgReaches(from: CfgNode, to: CfgNode): Boolean =
    from.id() == to.id() || {
      val target = to.id()
      val seen = scala.collection.mutable.Set[Long](from.id())
      var frontier: List[CfgNode] = List(from)
      var depth = 0
      var reached = false
      while (frontier.nonEmpty && depth < 500 && !reached) {
        val next = frontier.flatMap(_.cfgNext.l).filter(n => seen.add(n.id()))
        reached = next.exists(_.id() == target)
        frontier = next
        depth += 1
      }
      reached
    }

  def fieldBaseString(e: Expression): Option[String] = e match {
    case i: Identifier => Some(i.name)
    case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
      c.argument.l match {
        case List(base, field) => fieldBaseString(base).map(b => s"$b.${field.code}")
        case _ => None
      }
    case _ => None
  }

  def fieldAccessTarget(e: Expression): Option[(String, String)] = e match {
    case c: Call if c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectFieldAccess" =>
      c.argument.l match {
        case List(base, field) => fieldBaseString(base).map(b => (b, field.code))
        case _ => None
      }
    case _ => None
  }

  def fieldPathAvoidsReset(baseName: String, fieldName: String, from: CfgNode, to: CfgNode): Boolean = {
    def isReset(n: CfgNode): Boolean =
      n.ast.isCall.name("<operator>.assignment").exists { a =>
        a.argument.l.headOption.exists(lhs => fieldAccessTarget(lhs).contains((baseName, fieldName)))
      }
    if (from.id() == to.id()) true
    else {
      val seen = scala.collection.mutable.Set[Long](from.id())
      var frontier: List[CfgNode] = List(from)
      var steps = 0
      var reached = false
      while (frontier.nonEmpty && steps < 500 && !reached) {
        val next = frontier.flatMap(_.cfgNext.l).filter(n => seen.add(n.id()))
        if (next.exists(_.id() == to.id())) reached = true
        frontier = next.filterNot(isReset)
        steps += 1
      }
      reached
    }
  }

  def isExternalInputCallName(name: String): Boolean =
    name == "rand" || name == "getenv" ||
      MacroIdentifierAliases.valueOf(name).exists(a => a == "rand" || a == "getenv")

  lazy val externalInputSourceMaterialized: List[CfgNode] = (
    cpg.call.filter(c => c.name == "fgets" || c.name == "fgetws").argument(1).flatMap(a => a :: bufferBaseIdentifier(a).filter(_.id() != a.id()).toList) ++
      cpg.call.filter(_.name == "fscanf").argument(3).flatMap(a => a :: bufferBaseIdentifier(a).filter(_.id() != a.id()).toList) ++
      cpg.call.filter(_.name == "recv").argument(2).flatMap(a => a :: bufferBaseIdentifier(a).filter(_.id() != a.id()).toList) ++
      cpg.call.filter(c => isExternalInputCallName(c.name))
  ).l
  def externalInputSource: Iterator[CfgNode] = externalInputSourceMaterialized.iterator

  private def declOnlyFallback(direct: List[Method]): List[Method] =
    direct.filter(_.isExternal).flatMap { stub =>
      val prefix = stub.fullName.takeWhile(_ != '(')
      methodsByName.getOrElse(stub.name, Nil).filter(m => !m.isExternal && m.fullName.takeWhile(_ != '(') == prefix)
    }

  def resolvedCallees(call: Call): List[Method] = {
    val direct = call.callee.l
    direct ++ declOnlyFallback(direct) ++ (if (call.name == "<operator>.pointerCall") {
      call.receiver.headOption.collect { case i: Identifier => i.name }.toList.flatMap { ptrName =>
        call.method.ast.isCall.filter(_.name == "<operator>.assignment").l
          .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == ptrName; case _ => false })
          .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          .lastOption
          .flatMap(_.argument.l.drop(1).headOption)
          .collect { case mr: MethodRef => mr.methodFullName }
          .flatMap(fn => cpg.method.filter(_.fullName == fn).headOption)
          .toList
      }
    } else Nil)
  }

  def extractConstructedClassName(rhs: Expression): Option[String] = rhs match {
    case c: Call if c.name == "<operator>.new" =>
      c.argument.l.headOption.flatMap { arg =>
        arg.ast.isCall.filterNot(_.name.startsWith("<operator>")).l.headOption.map(_.name.split("\\.").last)
      }
    case c: Call if !c.name.startsWith("<operator>") => Some(c.name.split("\\.").last)
    case _ => None
  }

  lazy val methodsByName: Map[String, List[Method]] = cpg.method.l.groupBy(_.name)

  def resolvedVirtualCallee(call: Call): List[Method] =
    if (call.dispatchType != "DYNAMIC_DISPATCH" || call.callee.l.exists(_.ast.isCall.nonEmpty)) Nil
    else {
      val namespacePrefix = call.methodFullName.split("\\.").dropRight(2).mkString(".")
      call.receiver.headOption.collect { case i: Identifier => i }.toList.flatMap { recv =>
        call.method.ast.isCall.filter(_.name == "<operator>.assignment").l
          .filter(_.argument.l.headOption.exists { case i: Identifier => i.name == recv.name; case _ => false })
          .sortBy(_.lineNumber.getOrElse(Int.MaxValue))
          .lastOption
          .flatMap(_.argument.l.drop(1).headOption)
          .flatMap(extractConstructedClassName)
          .toList
          .flatMap { className =>
            methodsByName.getOrElse(call.name, Nil).filter { m =>
              val segs = m.fullName.split("\\.")
              segs.contains(className) && (namespacePrefix.isEmpty || m.fullName.startsWith(namespacePrefix + "."))
            }
          }
      }
    }

  lazy val methodByExactFullName: Map[String, Method] =
    cpg.method.l.groupBy(_.fullName).view.mapValues(_.head).toMap
  lazy val structFieldFunctionAssignments: Map[String, List[Method]] =
    cpg.call.filter(_.name == "<operator>.assignment").l.flatMap { a =>
      val fieldNameOpt = a.argument.l.headOption.collect {
        case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
          fa.argument.l.drop(1).headOption.map(_.code)
      }.flatten
      val targetMethodOpt = a.argument.l.drop(1).headOption.collect { case mr: MethodRef => mr.methodFullName }
        .flatMap(fn => methodByExactFullName.get(fn))
      (fieldNameOpt, targetMethodOpt) match {
        case (Some(fieldName), Some(m)) => Some((fieldName, m))
        case _ => None
      }
    }.groupBy(_._1).view.mapValues(_.map(_._2)).toMap

  def resolvedStructFieldPointerCallees(call: Call): List[Method] =
    if (call.name != "<operator>.pointerCall") Nil
    else
      call.receiver.headOption.collect {
        case fa: Call if fa.name == "<operator>.fieldAccess" || fa.name == "<operator>.indirectFieldAccess" =>
          fa.argument.l.drop(1).headOption.map(_.code)
      }.flatten.toList.flatMap(fieldName => structFieldFunctionAssignments.getOrElse(fieldName, Nil))

  lazy val dynamicDispatchCallsByName: Map[String, List[Call]] =
    cpg.call.l.filter(_.dispatchType == "DYNAMIC_DISPATCH").groupBy(_.name)

  def virtualDispatchCallSitesInto(m: Method): List[Call] =
    dynamicDispatchCallsByName.getOrElse(m.name, Nil)
      .filter(call => resolvedVirtualCallee(call).exists(_.fullName == m.fullName))

  def callSitesIntoIncludingDeclOnlySiblings(m: Method): List[Call] = {
    val prefix = m.fullName.takeWhile(_ != '(')
    methodsByName.getOrElse(m.name, Nil)
      .filter(sib => sib.fullName.takeWhile(_ != '(') == prefix)
      .flatMap(_.callIn.l)
  }

  val copyOrAppendFns = Set("strcpy", "strncpy", "wcscpy", "wcsncpy", "memcpy", "wmemcpy", "strcat", "strncat", "wcscat", "wcsncat")

  def candidateWrites(identName: String, m: Method, beforeLine: Int): List[Call] = {
    val assignWrites: List[Call] = m.ast.isCall.filter(_.name == "<operator>.assignment").l
      .filter(a => a.argument.l.headOption.exists { case t: Identifier => t.name == identName; case _ => false })
    val copyWrites: List[Call] = m.ast.isCall.name(copyOrAppendFns.toSeq: _*).l
      .filter(c => bufferBaseName(c.argument(1)).contains(identName))
    (assignWrites ++ copyWrites)
      .filter(_.lineNumber.getOrElse(Int.MaxValue) < beforeLine)
      .sortBy(_.lineNumber.getOrElse(Int.MinValue))
  }

  def lastLiteralSourcedWrite(identName: String, m: Method, beforeLine: Int): Boolean =
    candidateWrites(identName, m, beforeLine)
      .lastOption
      .exists { lastWrite =>
        if (lastWrite.name == "<operator>.assignment") lastWrite.argument.l.drop(1).headOption.exists(_.isInstanceOf[Literal])
        else lastWrite.argument.l.lift(1).exists(_.isInstanceOf[Literal])
      }

  def callerEvidenceSteps(
      p: MethodParameterIn,
      depth: Int = 0,
      maxDepth: Int = 4,
      maxSteps: Int = 6
  ): List[Call] = {
    if (depth > maxDepth) Nil
    else {
      val m = p.method
      val sites = callSitesIntoIncludingDeclOnlySiblings(m)
      sites.flatMap { call =>
        call.argument.l.find(_.argumentIndex == p.index).toList.flatMap {
          case callerArg: Identifier =>
            val writes = candidateWrites(callerArg.name, call.method, call.lineNumber.getOrElse(Int.MaxValue))
            if (writes.nonEmpty) writes
            else if (call.method.parameter.name(callerArg.name).nonEmpty)
              call.method.parameter.name(callerArg.name).l.headOption.toList
                .flatMap(pp => callerEvidenceSteps(pp, depth + 1, maxDepth, maxSteps))
            else List(call)
          case _ => List(call)
        }
      }.take(maxSteps)
    }
  }

  val parameterAlwaysNonExternalMemo: scala.collection.mutable.Map[Long, Boolean] = scala.collection.mutable.Map.empty
  def parameterAlwaysNonExternal(
      p: MethodParameterIn,
      isKnownExternallyTainted: (String, Method) => Boolean,
      depth: Int = 0
  ): Boolean = {
    if (depth > 4) false
    else parameterAlwaysNonExternalMemo.getOrElseUpdate(p.id(), {
      val m = p.method
      val sites = callSitesIntoIncludingDeclOnlySiblings(m)
      sites.nonEmpty && sites.forall { call =>
        call.argument.l.find(_.argumentIndex == p.index).exists {
          case _: Literal => true
          case callerArg: Identifier if isKnownExternallyTainted(callerArg.name, call.method) => false
          case callerArg: Identifier if lastLiteralSourcedWrite(callerArg.name, call.method, call.lineNumber.getOrElse(Int.MaxValue)) => true
          case callerArg: Identifier if call.method.parameter.name(callerArg.name).nonEmpty =>
            call.method.parameter.name(callerArg.name).l.headOption.exists(pp => parameterAlwaysNonExternal(pp, isKnownExternallyTainted, depth + 1))
          case _ => false
        }
      }
    })
  }
}
