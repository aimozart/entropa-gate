#!/usr/bin/env bash
# The checks public CI cannot run, to run before a release from a tree that has their inputs. They check that:
#  - no licensed standards text is in any tracked file (needs the standards store);
#  - every PCI DSS quote of the control register is inside the clause it cites (needs the standards store);
#  - every register quote is found in its source document (needs the source documents);
#  - the question sets were frozen before the retrieval code existed and are unchanged since (needs the plan
#    docs/plans/R1.md and the history that holds the freeze).
# A missing input is a failure here, never a skip. ENTROPA_STANDARDS_STORE, E1_STANDARDS_DIR and E1_PUBLIC_SOURCES_DIR
# say where the inputs are.
set -euo pipefail
cd "$(dirname "$0")/.."
unset E1_ALLOW_MISSING_SOURCES
exec python3 -B -m unittest -v \
  tools.controls.tests.test_r1_no_licensed_text_in_git \
  tools.controls.tests.test_r1_citations \
  tools.controls.tests.test_register \
  tools.controls.tests.test_r1_freeze
