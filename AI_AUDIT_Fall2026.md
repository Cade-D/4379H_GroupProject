# AI_AUDIT— Team AI Verification Log

CS 4379H Cryptography, Fall 2026

**Team name / number:** 2

**Paper:** Terrapin Attack: Breaking SSH Channel Integrity By Sequence Number Manipulation

**AI assistant(s) used (name and version, e.g., “ChatGPT (GPT-5), Claude (Sonnet 5)”):** Google Gemini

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
| 6 | | | | | | | |
| 7 | | | | | | | |
| 8 | | | | | | | |
| 9 | | | | | | | |
| 10 | | | | | | | |

## End-of-semester summary (fill in before the final demo)

**Total AI outputs logged: \_\_\_\_\_\_    Verified correct: \_\_\_\_\_\_    Failed verification:** 0

**The two most consequential AI failures (present these in Task 6, lessons learned):**

Failure 1: AI couldn’t locate the new location of needed libraries to get the code working at the beginning of the project.

Failure 2: AI didn’t fully read the paper so I had to tell it what exactly was done.

**Which verification habit saved your team the most time?**

Directly testing any suggestions the AI gave was the fastest way of verifying its solutions for us.
