// CWE-191: integer underflow (unchecked subtraction on tainted data that can wrap negative).
import io.shiftleft.codepropertygraph.generated.nodes.{AstNode, Call, ControlStructure, Expression, Identifier, Literal, MethodParameterIn}
import CheckerCommon._
import CheckerDSL._

def arithOps = List("<operator>.subtraction", "<operator>.assignmentMinus", "<operator>.postDecrement", "<operator>.preDecrement", "<operator>.multiplication")
def sink = cpg.call.name(arithOps: _*).argument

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

val guardOps = Set(
  "<operator>.lessThan", "<operator>.lessEqualsThan",
  "<operator>.greaterThan", "<operator>.greaterEqualsThan",
  "<operator>.equals", "<operator>.notEquals"
)

val everWrittenGlobalNames: Set[(String, String)] = cpg.call.filter(_.name == "<operator>.assignment").l.flatMap { a =>
  a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => (i.name, i.typeFullName) }
}.toSet
def isNeverWrittenGlobal(e: Expression): Boolean = e match {
  case i: Identifier if i.code.startsWith("<global> ") => !everWrittenGlobalNames.contains((i.name, i.typeFullName))
  case _ => false
}

lazy val minConstants: Map[String, BigInt] = Map(
  "CHAR_MIN" -> BigInt(-128), "SCHAR_MIN" -> BigInt(-128),
  "SHRT_MIN" -> BigInt(-32768),
  "INT_MIN" -> BigInt(-2147483648L),
  "LONG_MIN" -> BigInt("-9223372036854775808"),
  "LLONG_MIN" -> BigInt("-9223372036854775808")
)
lazy val typeRanges: Map[String, (BigInt, BigInt)] = Map(
  "char" -> (BigInt(-128), BigInt(127)), "signedchar" -> (BigInt(-128), BigInt(127)),
  "short" -> (BigInt(-32768), BigInt(32767)), "shortint" -> (BigInt(-32768), BigInt(32767)),
  "int" -> (BigInt(-2147483648L), BigInt(2147483647L)),
  "long" -> (BigInt("-9223372036854775808"), BigInt("9223372036854775807")),
  "longlong" -> (BigInt("-9223372036854775808"), BigInt("9223372036854775807")),
  "int64_t" -> (BigInt("-9223372036854775808"), BigInt("9223372036854775807")),
  "unsignedchar" -> (BigInt(0), BigInt(255)),
  "unsignedshort" -> (BigInt(0), BigInt(65535)), "unsignedshortint" -> (BigInt(0), BigInt(65535)),
  "unsignedint" -> (BigInt(0), BigInt(4294967295L)), "unsigned" -> (BigInt(0), BigInt(4294967295L)),
  "unsignedlong" -> (BigInt(0), BigInt("18446744073709551615")),
  "unsignedlonglong" -> (BigInt(0), BigInt("18446744073709551615")),
  "uint64_t" -> (BigInt(0), BigInt("18446744073709551615")),
  "uint32_t" -> (BigInt(0), BigInt(4294967295L)),
  "uint16_t" -> (BigInt(0), BigInt(65535)),
  "uint8_t" -> (BigInt(0), BigInt(255)),
  "size_t" -> (BigInt(0), BigInt("18446744073709551615"))
)

def literalOrConstValue(e: Expression): Option[BigInt] = e match {
  case lit: Literal =>
    scala.util.Try(BigInt(lit.code.trim.stripSuffix("LL").stripSuffix("L").stripSuffix("l").stripSuffix("U").stripSuffix("u"))).toOption
  case i: Identifier if minConstants.contains(i.name) => minConstants.get(i.name)
  case c: Call if minConstants.contains(c.name) => minConstants.get(c.name)
  case c: Call if c.name == "<operator>.subtraction" && c.argument.l.size == 2 =>
    for { a <- literalOrConstValue(c.argument(1)); b <- literalOrConstValue(c.argument(2)) } yield a - b
  case c: Call if c.name == "<operator>.addition" && c.argument.l.size == 2 =>
    for { a <- literalOrConstValue(c.argument(1)); b <- literalOrConstValue(c.argument(2)) } yield a + b
  case c: Call if c.name == "<operator>.multiplication" && c.argument.l.size == 2 =>
    for { a <- literalOrConstValue(c.argument(1)); b <- literalOrConstValue(c.argument(2)) } yield a * b
  case c: Call if c.name == "<operator>.division" && c.argument.l.size == 2 =>
    for { a <- literalOrConstValue(c.argument(1)); b <- literalOrConstValue(c.argument(2)); if b != 0 } yield a / b
  case _ => None
}

def declaredTypeRange(identName: String, m: Method): Option[(BigInt, BigInt)] =
  (m.local.name(identName).typeFullName.l.headOption orElse m.parameter.name(identName).typeFullName.l.headOption).flatMap { t =>
    typeRanges.get(t.replaceAll("\\s+", "").toLowerCase)
  }

val mutatingOps = Set(
  "<operator>.postIncrement", "<operator>.preIncrement",
  "<operator>.postDecrement", "<operator>.preDecrement",
  "<operator>.assignmentPlus", "<operator>.assignmentMinus",
  "<operator>.assignmentMultiplication", "<operator>.assignmentDivision"
)
val allAssignmentCallsInMethodMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
def allAssignmentCallsInMethod(m: Method): List[Call] =
  allAssignmentCallsInMethodMemo.getOrElseUpdate(m.id(), m.ast.isCall.filter(_.name == "<operator>.assignment").l)
val mutatingCallsInMethodMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
def mutatingCallsInMethod(m: Method): List[Call] =
  mutatingCallsInMethodMemo.getOrElseUpdate(m.id(), m.ast.isCall.filter(c => mutatingOps.contains(c.name)).l)

val addressTakenArgCallsInMethodMemo: scala.collection.mutable.Map[Long, List[Call]] = scala.collection.mutable.Map.empty
def addressTakenArgCallsInMethod(m: Method): List[Call] =
  addressTakenArgCallsInMethodMemo.getOrElseUpdate(m.id(), m.ast.isCall.filter { c =>
    c.name != "<operator>.addressOf" && c.argument.l.exists {
      case a: Call => a.name == "<operator>.addressOf"
      case _ => false
    }
  }.l)
def identNameHasAddressTaken(identName: String, m: Method, excludeId: Long): Boolean =
  addressTakenArgCallsInMethod(m).exists { c =>
    c.id() != excludeId && c.argument.l.exists {
      case a: Call if a.name == "<operator>.addressOf" =>
        a.argument.l.headOption.exists { case i: Identifier => i.name == identName; case _ => false }
      case _ => false
    }
  }

def resolvesToSimpleConstant(identName: String, m: Method, beforeLine: Int, excludeId: Long, depth: Int = 0): Option[BigInt] = {
  if (depth > 25) None
  else {
    val assigns = allAssignmentCallsInMethod(m).filter { a =>
      a.argument.l.headOption.exists { case id: Identifier => id.name == identName; case _ => false } &&
        a.lineNumber.getOrElse(Int.MaxValue) < beforeLine
    }.sortBy(_.lineNumber.getOrElse(Int.MaxValue))
    val everMutated = mutatingCallsInMethod(m).exists { c =>
      c.id() != excludeId &&
        c.argument.l.headOption.exists { case id: Identifier => id.name == identName; case _ => false }
    } || identNameHasAddressTaken(identName, m, excludeId)
    if (everMutated) None
    else assigns.lastOption.flatMap { a =>
      a.argument.l.drop(1).headOption.flatMap {
        case rhsIdent: Identifier =>
          literalOrConstValue(rhsIdent).orElse(
            resolvesToSimpleConstant(rhsIdent.name, m, a.lineNumber.getOrElse(beforeLine - 1), excludeId, depth + 1)
          )
        case other => literalOrConstValue(other)
      }
    }
  }
}

def evalCompare(op: String, lhs: BigInt, rhs: BigInt): Boolean = op match {
  case "<operator>.lessThan" => lhs < rhs
  case "<operator>.lessEqualsThan" => lhs <= rhs
  case "<operator>.greaterThan" => lhs > rhs
  case "<operator>.greaterEqualsThan" => lhs >= rhs
  case "<operator>.equals" => lhs == rhs
  case "<operator>.notEquals" => lhs != rhs
  case _ => true
}

def isReachableGivenValue(node: AstNode, identName: String, value: BigInt): Boolean = node.astParent match {
  case m: Method => true
  case cs: ControlStructure if cs.controlStructureType == "IF" =>
    val nodeId = node.id()
    val inThen = cs.whenTrue.ast.id.toSet.contains(nodeId)
    val inElse = cs.whenFalse.ast.id.toSet.contains(nodeId)
    val conditionHoldsOpt: Option[Boolean] = cs.condition.headOption.flatMap {
      case c: Call if guardOps.contains(c.name) && c.argument.l.size == 2 =>
        val args = c.argument.l
        val lhsIsIdent = args(0) match { case i: Identifier => i.name == identName; case _ => false }
        val rhsIsIdent = args(1) match { case i: Identifier => i.name == identName; case _ => false }
        if (lhsIsIdent) literalOrConstValue(args(1)).map(bound => evalCompare(c.name, value, bound))
        else if (rhsIsIdent) literalOrConstValue(args(0)).map(bound => evalCompare(c.name, bound, value))
        else None
      case _ => None
    }
    val stillReachable = conditionHoldsOpt match {
      case Some(holds) if inThen => holds
      case Some(holds) if inElse => !holds
      case _ => true
    }
    stillReachable && isReachableGivenValue(cs, identName, value)
  case other => isReachableGivenValue(other, identName, value)
}

def identityKey(e: Expression): Option[String] = e match {
  case i: Identifier => Some(i.name)
  case c: Call if c.name == "<operator>.indirectFieldAccess" || c.name == "<operator>.fieldAccess" =>
    for {
      base <- c.argument.l.headOption.flatMap(identityKey)
      field <- c.argument.l.drop(1).headOption.collect { case f: FieldIdentifier => f.canonicalName }
    } yield s"$base->$field"
  case _ => None
}

def reassignedBetween(m: Method, identName: String, afterLine: Int, beforeLine: Int): Boolean =
  m.ast.isCall.filter(_.name == "<operator>.assignment").l.exists { asn =>
    val line = asn.lineNumber.getOrElse(Int.MinValue)
    line > afterLine && line < beforeLine &&
      scala.util.Try(asn.argument(1)).toOption.exists(a => identityKey(a).contains(identName))
  }

def isGuarded(sinkCall: Call, identName: String): Boolean = {
  val sinkLine = sinkCall.lineNumber.getOrElse(Int.MinValue)
  sinkCall.method.ast.isCall.name(guardOps.toSeq: _*).l.exists { g =>
    val gLine = g.lineNumber.getOrElse(Int.MaxValue)
    gLine < sinkLine &&
      g.argument.l.exists(a => identityKey(a).contains(identName)) &&
      !reassignedBetween(sinkCall.method, identName, gLine, sinkLine)
  }
}

def conditionGuardsIdent(cond: Expression, identName: String): Boolean = cond match {
  case c: Call if c.name == "<operator>.logicalOr" || c.name == "<operator>.logicalAnd" || c.name == "<operator>.logicalNot" =>
    c.argument.l.exists(a => conditionGuardsIdent(a, identName))
  case c: Call if c.name == "<operator>.conditional" =>
    c.argument.l.headOption.exists(cond2 => conditionGuardsIdent(cond2, identName))
  case c: Call if c.dispatchType == "INLINED" =>
    c.astChildren.collect { case b: Block => b }.l.flatMap(_.astChildren.l).exists {
      case e: Expression => conditionGuardsIdent(e, identName)
      case _ => false
    }
  case c: Call if guardOps.contains(c.name) =>
    c.argument.l.exists(a => identityKey(a).contains(identName))
  case _ => false
}
def identityCfgReachesAvoidingReassign(identName: String, from: CfgNode, to: CfgNode): Boolean = {
  def isTarget(e: Expression) = identityKey(e).contains(identName)
  def isReassign(n: CfgNode): Boolean = n match {
    case a: Call if a.name == "<operator>.assignment" => a.argument.l.headOption.exists(isTarget)
    case a: Call => a.argument.l.exists {
      case addr: Call if addr.name == "<operator>.addressOf" => addr.argument.l.headOption.exists(isTarget)
      case _ => false
    }
    case _ => false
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
      frontier = next.filterNot(isReassign)
      steps += 1
    }
    reached
  }
}

def isMacroCollapsedGuarded(sinkCall: Call, identName: String): Boolean =
  sinkCall.method.ast.isControlStructure.filter(_.controlStructureType == "IF").l.exists { ifCs =>
    (ifCs.whenTrue.ast.isReturn.nonEmpty || ifCs.whenTrue.ast.isControlStructure.filter(_.controlStructureType == "GOTO").nonEmpty) &&
      ifCs.condition.l.exists(cond =>
        conditionGuardsIdent(cond, identName) && identityCfgReachesAvoidingReassign(identName, cond, sinkCall)
      )
  }

def isLoopControlDecrement(sc: Call): Boolean =
  sc.method.ast.isControlStructure.filter(cs => Set("WHILE", "FOR", "DO").contains(cs.controlStructureType)).l.exists { cs =>
    cs.condition.l.exists(_.ast.id.toSet.contains(sc.id()))
  }

def hasNoIdentifiers(e: Expression): Boolean =
  e.ast.isIdentifier.isEmpty && e.ast.isCall.name("fgets", "fgetws", "fscanf", "recv", "rand", "getenv").isEmpty
val taintableSinks = sink.l.filterNot(hasNoIdentifiers)

def dangerousUseSinksIn(m: Method): Iterator[Expression] =
  m.ast.isCall.filter(_.name == "<operator>.indirectIndexAccess").argument(2) ++
  m.ast.isCall.name(
    "malloc", "calloc", "realloc", "OPENSSL_malloc", "OPENSSL_zalloc",
    "OPENSSL_realloc", "OPENSSL_clear_malloc", "OPENSSL_secure_malloc"
  ).argument ++
  m.ast.isCall.name(
    "memcpy", "memmove", "memset", "strncpy", "strlcpy", "strncat", "memcmp"
  ).argument(3) ++
  m.ast.isCall.name(guardOps.toSeq: _*).argument

def flowsToDangerousUse(sinkExpr: Expression): Boolean =
  if (!useWideOpenSources) true
  else scala.util.Try {
    dangerousUseSinksIn(sinkExpr.method).reachableByFlows(Iterator.single(sinkExpr)).nonEmpty
  }.getOrElse(false)

val emitter = new Emitter("__VISHAP_OUT_FILE__")

def exprIdentName(e: Expression): Option[String] = e match {
  case i: Identifier => Some(i.name)
  case _ => None
}
def isSafeBitRotation(e: Expression): Boolean = e match {
  case c: Call if c.name == "<operator>.or" || c.name == "<operator>.xor" =>
    val args = c.argument.l
    args.size == 2 && {
      def asShift(a: Expression, opName: String): Option[Expression] =
        a match { case sc: Call if sc.name == opName => sc.argument.l.headOption; case _ => None }
      val lefts  = args.flatMap(a => asShift(a, "<operator>.shiftLeft"))
      val rights = args.flatMap(a => asShift(a, "<operator>.arithmeticShiftRight"))
      lefts.size == 1 && rights.size == 1 &&
        exprIdentName(lefts.head).exists(n => exprIdentName(rights.head).contains(n))
    }
  case _ => false
}

def unwrapCastLike(e: Expression): Expression = e match {
  case c: Call if c.name == "<operator>.cast" =>
    c.argument.l.lastOption.map(unwrapCastLike).getOrElse(c)
  case c: Call if c.name == "<operator>.pointerCall" && c.argument.l.size == 1 =>
    c.argument.l.headOption.map(unwrapCastLike).getOrElse(c)
  case _ => e
}

def isSizeofExpr(e: Expression, depth: Int = 0): Boolean = if (depth > 3) false else unwrapCastLike(e) match {
  case c: Call if c.name == "<operator>.sizeOf" => true
  case c: Call if c.name == "<operator>.multiplication" && c.argument.l.size == 2 =>
    val a = unwrapCastLike(c.argument(1))
    val b = unwrapCastLike(c.argument(2))
    def isNonzeroLiteral(x: Expression): Boolean = x match {
      case lit: Literal => lit.code.trim.toLowerCase.stripSuffix("u").stripSuffix("l").toLongOption.exists(_ != 0)
      case _ => false
    }
    def isSizeofCall(x: Expression): Boolean = x match { case cc: Call => cc.name == "<operator>.sizeOf"; case _ => false }
    (isSizeofCall(a) && isNonzeroLiteral(b)) || (isSizeofCall(b) && isNonzeroLiteral(a))
  case ident: Identifier =>
    val assignmentsToIdent = ident.method.ast.isCall.filter(_.name == "<operator>.assignment").l.filter { a =>
      a.argument.l.headOption.exists { case i: Identifier => i.name == ident.name; case _ => false }
    }
    assignmentsToIdent.nonEmpty && assignmentsToIdent.forall { a =>
      a.argument.l.drop(1).headOption.exists(rhs => isSizeofExpr(rhs, depth + 1))
    }
  case _ => false
}

def isNullLiteralBase(e: Expression): Boolean = unwrapCastLike(e) match {
  case lit: Literal => lit.code.trim == "0"
  case _ => false
}
def isFieldChainOnNullBase(e: Expression): Boolean = e match {
  case c: Call if c.name == "<operator>.indirectFieldAccess" || c.name == "<operator>.fieldAccess" || c.name == "<operator>.indirectIndexAccess" =>
    c.argument.l.headOption.exists(base => isNullLiteralBase(base) || isFieldChainOnNullBase(base))
  case _ => false
}
def isOffsetofExpr(e: Expression): Boolean = unwrapCastLike(e) match {
  case c: Call if c.name == "<operator>.addressOf" =>
    c.argument.l.headOption.exists(isFieldChainOnNullBase)
  case _ => false
}

def isOffsetofSiblingGuarded(sc: Call): Boolean =
  sc.name == "<operator>.subtraction" && sc.argument.l.exists(isOffsetofExpr)

lazy val typedefAliases: Map[String, String] =
  cpg.typeDecl.l.flatMap(t => t.aliasTypeFullName.filter(a => a.nonEmpty && a != t.name).map(a => t.name -> a)).toMap
def resolveTypedef(t: String): String = {
  def strip(x: String) = x.replaceAll("\\[.*\\]", "").replace("*", "").replace("&", "")
    .replaceAll("\\b(const|volatile|register|static)\\b", "").trim
  var cur = strip(t); var hops = 0
  while (hops < 4 && typedefAliases.contains(cur)) { cur = strip(typedefAliases(cur)); hops += 1 }
  cur
}
def looksFloatingPointType(t: String): Boolean = {
  val norm = (t.replaceAll("\\[.*\\]", "") + " " + resolveTypedef(t)).toLowerCase
  norm.contains("float") || norm.contains("double")
}
def isFloatingPointArithmetic(sinkExpr: Expression, sc: Call): Boolean =
  Set("<operator>.subtraction", "<operator>.multiplication", "<operator>.addition").contains(sc.name) &&
    sc.argument.l.size == 2 && sc.argument.l.exists(o => o.id() != sinkExpr.id() && isFloatingPointSink(o))
val floatLiteralShape = "([0-9]+\\.[0-9]*|\\.[0-9]+|[0-9]+)([eE][-+]?[0-9]+)?[fFlL]?".r
def isFloatLiteral(l: Literal): Boolean = {
  val c = l.code.trim
  (c.contains(".") || c.toLowerCase.contains("e")) && !c.toLowerCase.startsWith("0x") && floatLiteralShape.pattern.matcher(c).matches()
}
def isFloatingPointSink(e: Expression): Boolean = e match {
  case l: Literal => isFloatLiteral(l)
  case i: Identifier => looksFloatingPointType(i.typeFullName)
  case c: Call if c.name == "<operator>.indirectFieldAccess" || c.name == "<operator>.fieldAccess" =>
    c.argument.l.drop(1).headOption.collect { case f: FieldIdentifier => f.canonicalName }
      .exists(fieldName => cpg.member.name(fieldName).typeFullName.l.exists(looksFloatingPointType))
  case c: Call if c.name == "<operator>.indirectIndexAccess" =>
    c.argument.l.headOption.exists(isFloatingPointSink)
  case c: Call if c.name == "<operator>.cast" =>
    c.argument.l.headOption.exists(isFloatingPointSink)
  case _ => false
}

def isUnexpandedMacroConstant(e: Expression): Boolean = e match {
  case i: Identifier => i.code.startsWith("<unknown>") && i.name.matches("[A-Z][A-Z0-9_]{2,}")
  case _ => false
}
lazy val classTypeNames: Set[String] =
  cpg.typeDecl.filterNot(_.isExternal).filter(t => t.aliasTypeFullName.forall(_.isEmpty))
    .filter(t => t.member.nonEmpty || t.method.nonEmpty).l.flatMap(t => List(t.name.trim, t.fullName.trim)).toSet
def isClassTypeName(t: String): Boolean = {
  val n = t.replaceAll("\\b(const|volatile|struct|class)\\b", "").replace("&", "").replaceAll("\\s+", " ").trim
  !n.contains("*") && !n.contains("[") && n.nonEmpty && classTypeNames.contains(n)
}
def isOverloadedOperatorCall(sc: Call): Boolean =
  Set("<operator>.subtraction", "<operator>.multiplication", "<operator>.addition", "<operator>.assignmentMinus",
      "<operator>.postDecrement", "<operator>.preDecrement").contains(sc.name) &&
    sc.argument.l.exists { a => val ts = declaredTypesOf(a); ts.nonEmpty && ts.forall(isClassTypeName) }
val arithReportOps = Set("<operator>.subtraction", "<operator>.multiplication", "<operator>.addition",
  "<operator>.division", "<operator>.modulo", "<operator>.minus", "<operator>.cast", "<operator>.assignmentMinus",
  "<operator>.assignmentPlus", "<operator>.assignmentMultiplication", "<operator>.postDecrement", "<operator>.preDecrement")
def arithReportKey(e: Expression): Long = {
  var cur: AstNode = e; var top: Long = e.id()
  var hops = 0
  while (hops < 50 && (cur.astParent match { case c: Call if arithReportOps.contains(c.name) => cur = c; top = c.id(); true; case _ => false })) hops += 1
  top
}
val reportedArithKeys = scala.collection.mutable.Set.empty[Long]
def isRemainderComplement(sc: Call): Boolean =
  (sc.name == "<operator>.subtraction" || sc.name == "<operator>.assignmentMinus") && sc.argument.l.size == 2 && {
    val a = sc.argument.l(0); val b = unwrapCastLike(sc.argument.l(1))
    b match {
      case r: Call if (r.name == "<operator>.modulo" || r.name == "<operator>.and") && r.argument.l.size == 2 =>
        val x = r.argument.l(0)
        unwrapCastLike(x).code.replaceAll("\\s+", "") == unwrapCastLike(a).code.replaceAll("\\s+", "") &&
          (r.name == "<operator>.modulo" || allTypesMatch(a, wideUnsignedType) || allTypesMatch(a, narrowUnsignedType))
      case _ => false
    }
  }

val wideUnsignedType = "(^|[^a-z0-9_])(unsigned( int| long( long)?)?|size_t|uintptr_t|uint(32|64)?(_t)?|u(32|64)|u_?long(long)?|u_int(32|64)_t|dword|uint_(fast|least)(32|64)_t)$".r
val narrowUnsignedType = "(^|[^a-z0-9_])(unsigned (char|short)|uint(8|16)_t|u(8|16)|u_?char|u_?short|u_int(8|16)_t|byte)$".r
def normType(t: String): String =
  t.replaceAll("\\[.*\\]", "").replace("*", "").replaceAll("\\b(const|volatile|register|static)\\b", "").replaceAll("\\s+", " ").trim.toLowerCase
def typeChain(t: String): List[String] = {
  def strip(x: String) = x.replaceAll("\\[.*\\]", "").replace("*", "").replace("&", "")
    .replaceAll("\\b(const|volatile|register|static)\\b", "").trim
  var cur = strip(t); var hops = 0; val out = scala.collection.mutable.ListBuffer(normType(t))
  while (hops < 4 && typedefAliases.contains(cur)) { cur = strip(typedefAliases(cur)); out += normType(cur); hops += 1 }
  out.toList.distinct
}
lazy val memberTypesByField: Map[String, List[String]] =
  cpg.member.l.groupBy(_.name).view.mapValues(_.map(_.typeFullName).distinct).toMap
lazy val memberTypesByOwnerAndField: Map[(String, String), List[String]] =
  cpg.typeDecl.l.flatMap(t => t.member.l.map(m => ((t.name.trim, m.name), m.typeFullName)))
    .groupBy(_._1).view.mapValues(_.map(_._2).distinct).toMap
def ownerTypeName(t: String): String =
  t.replaceAll("\\[.*\\]", "").replace("*", "").replaceAll("\\b(const|volatile|struct|union)\\b", "").replaceAll("\\s+", " ").trim
def declaredTypesOf(e: Expression): List[String] = e match {
  case i: Identifier => List(i.typeFullName)
  case c: Call if c.name == "<operator>.indirectFieldAccess" || c.name == "<operator>.fieldAccess" =>
    c.argument.l.drop(1).headOption.collect { case f: FieldIdentifier => f.canonicalName }.map { fieldName =>
      val owner = c.argument.l.headOption.collect {
        case b: Identifier => ownerTypeName(b.typeFullName)
        case b: Call => ownerTypeName(b.typeFullName)
      }
      owner.flatMap(o => memberTypesByOwnerAndField.get((o, fieldName)))
        .getOrElse(memberTypesByField.getOrElse(fieldName, Nil))
    }.getOrElse(Nil)
  case c: Call if c.name == "<operator>.indirectIndexAccess" => c.argument.l.headOption.map(declaredTypesOf).getOrElse(Nil)
  case c: Call if c.name == "<operator>.cast" => c.argument.l.headOption.map(a => List(a.code)).getOrElse(Nil)
  case _ => Nil
}
def allTypesMatch(e: Expression, re: scala.util.matching.Regex): Boolean = {
  val ts = declaredTypesOf(e)
  ts.nonEmpty && ts.forall(t => typeChain(t).exists(n => re.findFirstIn(n).nonEmpty))
}
def isNonNegativeOperand(e: Expression): Boolean = e match {
  case l: Literal => !l.code.trim.startsWith("-")
  case c: Call if c.name == "<operator>.sizeOf" => true
  case other => allTypesMatch(other, wideUnsignedType) || allTypesMatch(other, narrowUnsignedType)
}
def isNonNegLiteral(e: Expression): Boolean = e match {
  case l: Literal => l.code.trim.matches("(0[xX][0-9a-fA-F]+|[0-9]+)[uUlL]*")
  case c: Call if c.name == "<operator>.sizeOf" => true
  case _ => false
}
val counterWriteOps = Set("<operator>.assignment", "<operator>.assignmentPlus", "<operator>.assignmentMinus",
  "<operator>.assignmentMultiplication", "<operator>.assignmentDivision", "<operator>.assignmentModulo",
  "<operator>.assignmentAnd", "<operator>.assignmentOr", "<operator>.assignmentXor",
  "<operator>.assignmentShiftLeft", "<operator>.assignmentShiftRight", "<operator>.assignmentArithmeticShiftRight",
  "<operator>.postIncrement", "<operator>.preIncrement", "<operator>.postDecrement", "<operator>.preDecrement")
val nonNegCounterMemo = scala.collection.mutable.Map.empty[(Long, String), Boolean]
def isNonNegativeCounter(e: Expression): Boolean = e match {
  case i: Identifier =>
    val m = i.method
    nonNegCounterMemo.getOrElseUpdate((m.id(), i.name), {
      val writes = m.ast.isCall.l.filter(c => counterWriteOps.contains(c.name) &&
        c.argument.l.headOption.exists { case t: Identifier => t.name == i.name; case _ => false })
      val addressTaken = m.ast.isCall.name("<operator>.addressOf").l
        .exists(_.argument.l.headOption.exists { case t: Identifier => t.name == i.name; case _ => false })
      val isCppFile = m.file.name.headOption.exists(f => f.matches(".*\\.(cpp|cc|cxx|hpp|hh|hxx|C)$"))
      val passedByReference = m.ast.isCall.l.filter(c => !c.name.startsWith("<operator>")).exists { c =>
        c.argument.l.exists {
          case a: Identifier if a.name == i.name =>
            val paramTypes = c.callee.l.filterNot(_.isExternal).flatMap(_.parameter.index(a.argumentIndex).typeFullName.l)
            if (paramTypes.isEmpty) isCppFile else paramTypes.exists(_.contains("&"))
          case _ => false
        }
      }
      m.local.name.l.contains(i.name) && m.parameter.name.l.forall(_ != i.name) && !addressTaken && !passedByReference &&
        writes.nonEmpty && writes.forall { w => w.name match {
          case "<operator>.assignment" | "<operator>.assignmentPlus" => w.argument.l.lift(1).exists(isNonNegLiteral)
          case "<operator>.postIncrement" | "<operator>.preIncrement" => true
          case _ => false
        } }
    })
  case _ => false
}
def isUnsignedMultiplicationSink(sinkExpr: Expression, sinkCall: Call): Boolean =
  sinkCall.name == "<operator>.multiplication" && sinkCall.argument.l.size == 2 && {
    val other = sinkCall.argument.l.filterNot(_.id() == sinkExpr.id()).headOption
    def wideUnsigned(x: Expression): Boolean = (x match {
      case c: Call if c.name == "<operator>.sizeOf" => true
      case _ => false
    }) || allTypesMatch(x, wideUnsignedType)
    wideUnsigned(sinkExpr) || other.exists(wideUnsigned) ||
      (allTypesMatch(sinkExpr, narrowUnsignedType) && other.exists(isNonNegativeOperand)) ||
      isNonNegativeCounter(sinkExpr)
  }

val relationalOps = Set("<operator>.greaterThan", "<operator>.greaterEqualsThan", "<operator>.lessThan",
  "<operator>.lessEqualsThan", "<operator>.notEquals")
def isForUpdateDecrement(sc: Call): Boolean =
  (sc.name == "<operator>.postDecrement" || sc.name == "<operator>.preDecrement" || sc.name == "<operator>.assignmentMinus") &&
    sc.argument.l.headOption.exists {
      case v: Identifier =>
        sc.method.ast.isControlStructure.filter(_.controlStructureType == "FOR").l.exists { cs =>
          val kids = cs.astChildren.l
          val inBody = kids.lastOption.exists(_.ast.id.toSet.contains(sc.id()))
          val cond = cs.condition.l
          cs.ast.id.toSet.contains(sc.id()) && !inBody && !cond.exists(_.ast.id.toSet.contains(sc.id())) &&
            cond.exists(_.ast.isCall.l.exists(c => relationalOps.contains(c.name) &&
              c.argument.l.exists { case x: Identifier => x.name == v.name; case _ => false }))
        }
      case _ => false
    }

def isPointerTypedSink(sinkExpr: Expression, sinkCall: Call): Boolean =
  sinkCall.name != "<operator>.multiplication" && {
    val inner = unwrapCastLike(sinkExpr)
    val ts = (inner match {
      case i: Identifier => List(i.typeFullName)
      case c: Call if c.name == "<operator>.indirectFieldAccess" || c.name == "<operator>.fieldAccess" => declaredTypesOf(c)
      case _ => Nil
    }).map(_.trim)
    ts.nonEmpty && ts.forall(t => t.endsWith("*") && t != "ANY")
  }

def isPointerOrArrayTyped(e: Expression): Boolean = unwrapCastLike(e) match {
  case c: Call if c.name == "<operator>.addressOf" => true
  case c: Call if c.name == "<operator>.indirectIndexAccess" || c.name == "<operator>.indexAccess" ||
      c.name == "<operator>.indirection" => false
  case x =>
    val ts = declaredTypesOf(x).map(_.trim)
    ts.nonEmpty && ts.forall(t => t != "ANY" && (t.endsWith("*") || t.contains("[")))
}
val addressChainOps = Set("<operator>.addition", "<operator>.subtraction", "<operator>.multiplication",
  "<operator>.shiftLeft", "<operator>.cast")
val pointerCombineOps = Set("<operator>.addition", "<operator>.subtraction", "<operator>.assignmentPlus",
  "<operator>.assignmentMinus")
def isAddressComputationSink(sinkExpr: Expression, sc: Call): Boolean = {
  val minusWithPointer = (sc.name == "<operator>.subtraction" || sc.name == "<operator>.assignmentMinus") &&
    sc.argument.l.exists(a => a.id() != sinkExpr.id() && isPointerOrArrayTyped(a))
  minusWithPointer || ((sc.name == "<operator>.subtraction" || sc.name == "<operator>.multiplication") && {
    var e: AstNode = sc; var res: Option[Boolean] = None; var hops = 0
    while (res.isEmpty && hops < 8) {
      e.astParent match {
        case p: Call if (p.name == "<operator>.indirectIndexAccess" || p.name == "<operator>.indexAccess") =>
          res = Some(p.argument.l.lift(1).exists(_.id() == e.id()))
        case p: Call if pointerCombineOps.contains(p.name) &&
            p.argument.l.exists(a => a.id() != e.id() && isPointerOrArrayTyped(a)) => res = Some(true)
        case p: Call if addressChainOps.contains(p.name) => e = p
        case _ => res = Some(false)
      }
      hops += 1
    }
    res.contains(true)
  })
}

def shiftAmountOf(e: Expression): Option[(String, String)] = unwrapCastLike(e) match {
  case c: Call if c.name == "<operator>.shiftLeft" && c.argument.l.size == 2 =>
    identityKey(unwrapCastLike(c.argument.l.head)).map(n => (n, c.argument.l(1).code.trim))
  case c: Call if c.name.matches("SHL\\d*") && c.argument.l.size == 2 =>
    identityKey(unwrapCastLike(c.argument.l.head)).map(n => (n, c.argument.l(1).code.trim))
  case c: Call if c.name == "<operator>.multiplication" && c.argument.l.size == 2 =>
    val as = c.argument.l
    as.indices.view.flatMap { i =>
      unwrapCastLike(as(1 - i)) match {
        case s: Call if s.name == "<operator>.shiftLeft" && s.argument.l.size == 2 &&
            unwrapCastLike(s.argument.l.head).code.trim.replaceAll("[uUlL]", "") == "1" =>
          identityKey(unwrapCastLike(as(i))).map(n => (n, s.argument.l(1).code.trim))
        case _ => None
      }
    }.headOption
  case _ => None
}
def isCarryPropagationSink(sc: Call): Boolean = {
  val sub: Option[Call] =
    if (sc.name == "<operator>.subtraction" || sc.name == "<operator>.assignmentMinus") Some(sc)
    else {
      var e: AstNode = sc
      while (e.astParent.isInstanceOf[Call] && e.astParent.asInstanceOf[Call].name == "<operator>.cast") e = e.astParent
      e.astParent match {
        case p: Call if p.name == "<operator>.subtraction" || p.name == "<operator>.assignmentMinus" => Some(p)
        case _ => None
      }
    }
  sub.exists { s =>
    val as = s.argument.l
    as.size == 2 && identityKey(unwrapCastLike(as.head)).exists { x =>
      shiftAmountOf(as(1)).exists { case (carry, k) =>
        s.method.ast.isCall.name("<operator>.assignment").l.exists { a =>
          a.argument.l.headOption.flatMap(t => identityKey(t)).contains(carry) &&
            a.argument.l.lift(1).map(unwrapCastLike).exists {
              case r: Call if r.name == "<operator>.arithmeticShiftRight" || r.name == "<operator>.logicalShiftRight" ||
                  r.name == "<operator>.shiftRight" =>
                r.argument.l.size == 2 && r.argument.l(1).code.trim == k &&
                  r.argument.l.head.ast.collect { case i: Identifier => i.name }.contains(x)
              case _ => false
            }
        }
      }
    }
  }
}

def isWrapThenPreIncrementIdiom(sc: Call): Boolean =
  (sc.name == "<operator>.postDecrement" || sc.name == "<operator>.preDecrement") &&
    sc.argument.l.headOption.flatMap(identityKey).exists { v =>
      sc.method.ast.isControlStructure.filter(_.controlStructureType == "FOR").l.exists { cs =>
        val kids = cs.astChildren.l
        val cond = cs.condition.l
        cs.ast.id.toSet.contains(sc.id()) && !kids.lastOption.exists(_.ast.id.toSet.contains(sc.id())) &&
          !cond.exists(_.ast.id.toSet.contains(sc.id())) &&
          cond.exists(_.ast.isCall.name("<operator>.preIncrement").l.exists(_.argument.l.headOption.flatMap(identityKey).contains(v)))
      }
    }

def isArgcArithmetic(sinkExpr: Expression, sc: Call): Boolean = unwrapCastLike(sinkExpr) match {
  case i: Identifier if i.name == "argc" && sc.method.name == "main" &&
      sc.method.parameter.l.headOption.exists(_.name == "argc") =>
    sc.name match {
      case "<operator>.postDecrement" | "<operator>.preDecrement" => true
      case "<operator>.subtraction" | "<operator>.assignmentMinus" =>
        sc.argument.l.headOption.exists(_.id() == sinkExpr.id()) &&
          sc.argument.l.lift(1).exists { case l: Literal => scala.util.Try(l.code.trim.toInt).toOption.exists(n => n >= 0 && n < 1000000); case _ => false }
      case _ => false
    }
  case _ => false
}

def classifyAndEmit(f: io.joern.dataflowengineoss.language.Path): Unit = {
  f.elements.lastOption match {
    case Some(sinkExpr: Expression) =>
      val sinkCallOpt = sinkExpr.astParent match { case c: Call => Some(c); case _ => None }
      val identNameOpt = identityKey(unwrapCastLike(sinkExpr))
      val guarded = ((sinkCallOpt, identNameOpt) match {
        case (Some(sc), Some(n)) if sc.name != "<operator>.multiplication" =>
          isGuarded(sc, n) || isMacroCollapsedGuarded(sc, n) ||
            ((sc.name == "<operator>.postDecrement" || sc.name == "<operator>.preDecrement") && isLoopControlDecrement(sc))
        case _ => false
      }) || isSafeBitRotation(sinkExpr) || isSizeofExpr(sinkExpr) || isOffsetofExpr(sinkExpr) ||
        sinkCallOpt.exists(isOffsetofSiblingGuarded) || isNeverWrittenGlobal(sinkExpr) ||
        isFloatingPointSink(sinkExpr) || sinkCallOpt.exists(sc => isFloatingPointArithmetic(sinkExpr, sc)) ||
        sinkCallOpt.exists(sc => isUnsignedMultiplicationSink(sinkExpr, sc) || isPointerTypedSink(sinkExpr, sc) ||
          isForUpdateDecrement(sc)) || isUnexpandedMacroConstant(unwrapCastLike(sinkExpr)) ||
        sinkCallOpt.exists(isOverloadedOperatorCall) || sinkCallOpt.exists(isRemainderComplement) ||
        sinkCallOpt.exists(sc => isAddressComputationSink(sinkExpr, sc) || isCarryPropagationSink(sc) ||
          isWrapThenPreIncrementIdiom(sc) || isArgcArithmetic(sinkExpr, sc)) ||
        (sinkExpr match { case c: Call => isWrapThenPreIncrementIdiom(c); case _ => false })
      if (!guarded && reportedArithKeys.add(arithReportKey(sinkExpr))) {
        val oracleKeyOpt = (sinkCallOpt, identNameOpt) match {
          case (Some(sc), Some(n)) =>
            val sinkLine = sc.lineNumber.getOrElse(Int.MinValue)
            LLMOracle.recordAmbiguous(
              sinkLine, n, sc.method, "underflow_safety",
              s"no recognized guard on '$n' before '${sc.code}' - is it provably safe anyway?"
            )
            Some((n, sinkLine))
          case _ => None
        }
        val conf = if (flowsToDangerousUse(sinkExpr)) Medium else Low
        val elems = f.elements.l
        val callerEvidence: List[Call] = elems.headOption match {
          case Some(param: MethodParameterIn) => callerEvidenceSteps(param)
          case _ => Nil
        }
        val displayFlow = (callerEvidence.map(FlowStep.of) ++ elems.map(FlowStep.of))
        oracleKeyOpt match {
          case Some(key) =>
            if (callerEvidence.isEmpty)
              emitter.emitOracleGated(conf, elems.map(FlowStep.of), None, Map.empty, key)
            else
              emitter.emitOracleGated(conf, FlowStep.of(elems.head), FlowStep.of(elems.last), displayFlow, None, Map.empty, key)
          case None =>
            if (callerEvidence.isEmpty) emitter.emit(conf, elems.map(FlowStep.of))
            else emitter.emit(conf, FlowStep.of(elems.head), FlowStep.of(elems.last), displayFlow, None)
        }
      }
    case _ => ()
  }
}

def emitConstantFold(c: Call, dataName: String, resultValue: BigInt): Unit = {
  val summary = s"'$dataName' resolves to a compile-time constant; ${c.code} evaluates to $resultValue, provably outside the destination type's valid range"
  emitter.emit(High, List(FlowStep.of(c)), Some(summary))
}

def tryConstantFoldProof(c: Call): Unit = if (!isWrapThenPreIncrementIdiom(c)) {
  val args = c.argument.l
  args.headOption.collect { case i: Identifier => i }.foreach { dataIdent =>
    val m = dataIdent.method
    val sinkLine = c.lineNumber.getOrElse(Int.MaxValue)
    resolvesToSimpleConstant(dataIdent.name, m, sinkLine, c.id()).foreach { dataVal =>
      declaredTypeRange(dataIdent.name, m).foreach { case (typeMin, typeMax) =>
        val resultOpt: Option[BigInt] = c.name match {
          case "<operator>.subtraction" if args.size == 2 => literalOrConstValue(args(1)).map(n => dataVal - n)
          case "<operator>.multiplication" if args.size == 2 => literalOrConstValue(args(1)).map(n => dataVal * n)
          case "<operator>.postDecrement" | "<operator>.preDecrement" => Some(dataVal - 1)
          case _ => None
        }
        resultOpt.filter(r => r < typeMin || r > typeMax).foreach { r =>
          if (isReachableGivenValue(c, dataIdent.name, dataVal))
            emitConstantFold(c, dataIdent.name, r)
        }
      }
    }
  }
}

import ValueRangeQueryApi._
new ValueRangeCpgPass(cpg).createAndApply()

import InterproceduralVRAQueryApi._
InterproceduralVRA.run(cpg)

def crossAware(e: Expression): Interval = e.valueRange match {
  case Interval.Top => e.valueRangeCrossFn
  case other => other
}

def tryVraRangeProof(c: Call): Unit = if (!isWrapThenPreIncrementIdiom(c)) {
  val args = c.argument.l
  args.headOption.collect { case i: Identifier => i }.foreach { dataIdent =>
    val m = dataIdent.method
    declaredTypeRange(dataIdent.name, m).foreach { case (typeMin, typeMax) =>
      val operandInType = crossAware(dataIdent) match {
        case Range(Finite(lo), Finite(hi)) => BigInt(lo) >= typeMin && BigInt(hi) <= typeMax
        case _ => false
      }
      val resultIntervalOpt: Option[Interval] = if (!operandInType) None else c.name match {
        case "<operator>.subtraction" if args.size == 2 =>
          args(1) match {
            case rhs: Expression => Some(crossAware(dataIdent) - crossAware(rhs))
            case _ => None
          }
        case "<operator>.postDecrement" | "<operator>.preDecrement" =>
          Some(crossAware(dataIdent) - Interval.point(1))
        case "<operator>.multiplication" if args.size == 2 =>
          args(1) match {
            case rhs: Expression => Some(crossAware(dataIdent) * crossAware(rhs))
            case _ => None
          }
        case _ => None
      }
      resultIntervalOpt.foreach {
        case Range(_, Finite(hi)) if BigInt(hi) < typeMin =>
          emitConstantFold(c, dataIdent.name, BigInt(hi))
        case Range(Finite(lo), _) if BigInt(lo) > typeMax =>
          emitConstantFold(c, dataIdent.name, BigInt(lo))
        case _ => ()
      }
    }
  }
}

try {
  cpg.call.name("<operator>.subtraction", "<operator>.postDecrement", "<operator>.preDecrement", "<operator>.multiplication").l.foreach(tryVraRangeProof)

  cpg.call.name(arithOps: _*).l.foreach(tryConstantFoldProof)

  import PointsToQueryApi._
  new PointsToCpgPass(cpg).createAndApply()
  val discovery = TaintPipeline(adaptiveSource, taintableSinks).relay(CrossFunctionAddressOf).discover()
  discovery.allFlows.foreach(classifyAndEmit)

  val taintedGlobalWrites: Set[(String, String)] = cpg.call.filter(_.name == "<operator>.assignment").l.flatMap { a =>
    val lhsGlobalOpt = a.argument.l.headOption.collect { case i: Identifier if i.code.startsWith("<global> ") => i }
    val rhsIdentOpt = a.argument.l.drop(1).headOption.collect { case i: Identifier => i }
    (lhsGlobalOpt, rhsIdentOpt) match {
      case (Some(g), Some(rhsIdent)) =>
        val src = if (useWideOpenSources) (cpg.method.parameter ++ externalInputSource) else scopedSource(rhsIdent.method)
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

  taintableSinks.groupBy(_.method).foreach { case (m, sinksInMethod) =>
    val relayedNames = globalRelayedTaintedNames(m)
    if (relayedNames.nonEmpty) {
      val relayedExprs = m.ast.isIdentifier.name(relayedNames.toSeq: _*).l
      if (relayedExprs.nonEmpty) sinksInMethod.iterator.reachableByFlows(relayedExprs.iterator).foreach(classifyAndEmit)
    }
  }
} finally {
  emitter.close()
  LLMOracle.writeAmbiguousSites("__VISHAP_ORACLE_SITES_FILE__")
}
