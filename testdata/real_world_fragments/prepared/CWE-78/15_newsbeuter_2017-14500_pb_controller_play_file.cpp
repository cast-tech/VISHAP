/*
 * Repo: akrennmair/newsbeuter
 * Commit: 26f5a4350f3ab5507bb8727051c87bb04660f333
 * CVE: CVE-2017-14500
 * NVD CWE: CWE-78
 * Original file: src/pb_controller.cpp
 * Original function: pb_controller::play_file
 * Tier: AUTO-EXTRACTED, passed automated checks (size, anchor, CWE-shape, dedupe, ext); not hand-verified; types/macros not stubbed.
 * Bug (NVD): Improper Neutralization of Special Elements used in an OS Command in the podcast playback function of Podbeuter in Newsbeuter 0.3 through 2.9 allows remote attackers to perform user-assisted code execution by crafting an RSS item with a media enclosure (i.e., a podcast file) that includes shell metacharacters in its fi
 * Fix (changed lines, for reference):
 *   - 	cmdline.append(" \"");
 *   - 	cmdline.append(utils::replace_all(file,"\"", "\\\""));
 *   - 	cmdline.append("\"");
 *   + 	cmdline.append(" \'");
 *   + 	cmdline.append(utils::replace_all(file,"'", "%27"));
 *   + 	cmdline.append("\'");
 */
void pb_controller::play_file(const std::string& file) {
	std::string cmdline;
	std::string player = cfg->get_configvalue("player");
	if (player == "")
		return;
	cmdline.append(player);
	cmdline.append(" \"");
	cmdline.append(utils::replace_all(file,"\"", "\\\""));
	cmdline.append("\"");
	stfl::reset();
	LOG(LOG_DEBUG, "pb_controller::play_file: running `%s'", cmdline.c_str());
	::system(cmdline.c_str());
}
