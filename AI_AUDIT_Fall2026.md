# AI_AUDIT— Team AI Verification Log

CS 4379H Cryptography, Fall 2026

**Team name / number:** 2

**Paper:** Terrapin Attack: Breaking SSH Channel Integrity By Sequence Number Manipulation

**AI assistant(s) used (name and version, e.g., “ChatGPT (GPT-5), Claude (Sonnet 5)”):** Google Gemini; Copilot (using the Copilot SDK in VS Code; model version not recorded)

## How to use this log

AI use in this project is required, not banned. Every AI output your team relies on (a claim you repeat, a citation you include, code you commit, an idea you adopt) must appear here as one row, whether or not it turned out to be correct. You do not need to log throwaway drafts or outputs you discarded without using.

One log per team, kept in the root of your GitHub repository and updated as you work, not reconstructed at the end. Commit history should show it growing over the semester. The completeness and honesty of this log is graded under Project Code; catching an AI error earns credit, hiding one costs it.

## Categories

| Code | Category |
| --- | --- |
| FC | Fabricated citation (paper, author, or venue that does not exist or does not say what was claimed) |
| NA | Nonexistent API or function (library, method, flag, or parameter that does not exist) |
| MR | Misstated result (real source, but the number, finding, or claim is wrong) |
| CW | Code runs but is wrong (executes without error, output is incorrect) |
| OC | Overclaim (true in a narrow case, stated as general) |
| OK | Verified correct (the output survived verification) |

## Log

*Role is one of: Reviewer, Archaeologist, Student Researcher, Reproducibility Checker, Quanta Correspondent. Add rows as needed.*

| # | Date | Role | What the AI claimed or produced (short quote or summary) | Category | Verified? (yes / no / partially) | How you checked it (source, test, experiment) | Team member |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | 9/24/26 | Reviewer | The AI produced a summary of the paper. | OK | Yes | Yes, we read the paper and the AI did a good job summarizing it. | Gavin O’Connor |
| 2 | 11/9/26 | Reviewer | AI helped find where in the code certain changes were needed to run outdated parts of the code that no longer ran correctly | OK | Yes | Made the changes in the spots the AI recommended, then ran the experiment | Cade Depoy |
| 3 | 11/11/26 | Student Researcher | AI helped with some syntax suggestions, and with error handling code. AI also helped remind me of certain methods available in Python that would be useful. | OK | Yes | I reviewed any code suggestions and made sure they were appropriate, also ran them to test | Cade Depoy |
| 4 | 11/24/26 | Student Researcher | AI helped come up with some ideas on what to test. | OK | Yes | I made sure to see if these topics have been tested before in this paper. | Gavin O’Connor |
| 5 | 11/24/26 | Student Researcher | AI helped me make a script that runs it all at once, instead of doing line by line from each. | OK | Yes | I ran it to make sure that all the scripts work. | Gavin O’Connor |
| 6 | 11/29/26 | Archaeologist | I asked AI to explain the project, its encryption algorithms, and ways to improve it. | — | Partially | AI inspected the repository and explained the existing experiments. I still need to independently check any claims I use in the report. | @ConnorOswalt |
| 7 | 11/29/26 | Student Researcher | AI helped me make a script that audits SSH debug logs for Terrapin mitigation and reports the relevant evidence. | OK | Yes | AI ran tests covering both strict-KEX markers, vulnerable ciphers, incomplete logs, and rekeys, including captured handshakes. | @ConnorOswalt |
| 8 | 11/29/26 | Reproducibility Checker | AI's first lab setup relied on the bundled legacy server host key. | — | No | The initial lab run failed because that key was invalid. AI changed the lab to generate a temporary host key. This setup failure does not fit the listed categories. | @ConnorOswalt |
| 9 | 11/29/26 | Reproducibility Checker | AI helped me create a controlled lab comparing patched and legacy SSH configurations with the Terrapin scanner and the log auditor. | OK | Yes | AI ran four handshake cases, including an AES-CTR control, and checked the scanner and auditor results. The lab tests negotiation and mitigation; it does not demonstrate a VNC exploit. | @ConnorOswalt |
| 10 | 11/29/26 | Student Researcher | AI helped me make a visualizer showing the SSH handshake, sequence numbers, and an illustrative VNC tunnel. | — | Yes | AI checked the interface in a browser. The animation is a simplified illustration, not a packet capture or proof that VNC was compromised. | @ConnorOswalt |
| 11 | 11/29/26 | Student Researcher | AI helped me build a local dashboard for two runs with an event timeline and a terminal-style layout. | — | Yes | AI tested the server and event streaming and checked the interface in a browser. The start-run function is still a placeholder, so the dashboard does not run the experiment yet. | @ConnorOswalt |
| 12 | 11/29/26 | Student Researcher | AI helped clean up generated files and organize the project documentation. | OK | Yes | AI checked the Git file list and ignore rules and moved feature instructions into a separate guide. | @ConnorOswalt |
| 13 | 11/29/26 | Student Researcher | I asked AI to add comments explaining the auditor, lab, dashboard, and visualizer. | — | Partially | AI ran 14 existing tests and checked Python syntax after adding the comments. The tests do not independently verify every explanation. | @ConnorOswalt |
| 14 | 11/29/26 | Student Researcher | AI converted this verification log from a Word document to Markdown. | OK | Yes | AI compared the Markdown against the original document's nonempty paragraphs and table cells. | @ConnorOswalt |
| 15 | 11/30/26 | Reproducibility Checker | AI connected the dashboard to the isolated SSH comparison and added live results and demo instructions. | — | Partially | AI ran 16 tests and a browser-driven Docker comparison; the four displayed verdicts matched the saved audit reports. Human review and independent verification are still needed. | @ConnorOswalt |
| 16 | 11/30/26 | Reproducibility Checker | AI added a dashboard experiment that sends real VNC framebuffer data through SSH and audits the tunnel's negotiation. | — | Partially | AI ran the Docker lab and browser flow, checked the RFB transfer, SSH forward logs, and contrasting ChaCha20/AES-CTR verdicts, and ran 20 tests. Human review and independent verification are still needed; this is not an exploit demonstration. | @ConnorOswalt |

## End-of-semester summary (fill in before the final demo)

**Total AI outputs logged:** 16    **Verified correct:** 9    **Failed verification:** 1

Six entries are partially verified and are not included in the verified or failed counts.

**The two most consequential AI failures (present these in Task 6, lessons learned):**

Failure 1: AI couldn’t locate the new location of needed libraries to get the code working at the beginning of the project.

Failure 2: AI didn’t fully read the paper so I had to tell it what exactly was done.

**Which verification habit saved your team the most time?**

Directly testing any suggestions the AI gave was the fastest way of verifying its solutions for us.
