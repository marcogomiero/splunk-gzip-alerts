"""Make bin/mailgz.py importable as the module "mailgz"."""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), os.pardir, "bin"))
