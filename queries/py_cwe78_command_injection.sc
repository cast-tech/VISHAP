// CWE-78: OS command injection.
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

val sink = cpg.call.name("system").argument(1)
val source = cpg.method.parameter

val flows = sink.reachableByFlows(source).l

val findingsJson = flows.map { f =>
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
}.mkString(",")

java.nio.file.Files.write(
  java.nio.file.Paths.get("__VISHAP_OUT_FILE__"),
  (s"[$findingsJson]").getBytes("UTF-8")
)
