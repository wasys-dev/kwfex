# Contributing to kwfex

Start a focused branch from the intended base and open a draft pull request. Keep generated output and local configuration out of the diff. Keep upstream licenses and attribution intact.

Keep the adapter independent of the compiler. Include the exact kernel and compiler revisions for VM evidence. Run bash scripts/test-adapter.sh with an empty output directory for the portable C and JS checks.

The read-only PR workflow checks the proposed merge. Inspect the pr-gate summary and the individual jobs. Include the source commit and workflow link in review notes. A newer push needs fresh evidence. Independent changes can proceed on separate branches during CI.

Use a companion PR for cross-repository changes. Link both proposals and test the exact combination before merging dependencies first. Never use a moving branch as a release pin. Package publication is separate from PR testing.
