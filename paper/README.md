# CoDA manuscript revision package

This directory archives the final revised manuscript for the *Internet of
Things* submission `IoT-73813-2026R1`.

- `Manuscript.tex` and `Bibliography.bib` are the submission sources.
- `images/` contains the three figures referenced by the manuscript.
- `Manuscript.pdf` is the clean compiled manuscript used for the final review.
- `revision/` contains the cover letter, point-by-point response sources, and
  the compiled reviewer-response PDF.

Compile `Manuscript.tex` before compiling `revision/review_response.tex`. The
response source imports manuscript labels from `Manuscript.aux` through
`xr-hyper`; the auxiliary file is generated locally and is intentionally not
tracked.
