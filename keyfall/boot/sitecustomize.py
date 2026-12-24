"""Python imports `sitecustomize` by itself at start-up, before any app code.

`keyfall run` puts this folder first on PYTHONPATH, so the recorder is in place in the
app and in every Python process the app starts. It does nothing outside `keyfall run`.
"""

import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))

# Do not hide another sitecustomize the user's Python may have: run that one too.
for _p in sys.path:
    _f = os.path.join(_p or ".", "sitecustomize.py")
    if os.path.abspath(_p or ".") != _here and os.path.isfile(_f):
        with open(_f, "rb") as _h:
            exec(compile(_h.read(), _f, "exec"), {"__name__": "sitecustomize", "__file__": _f})
        break

if os.environ.get("KEYFALL_RUN"):
    _root = os.environ.get("KEYFALL_ROOT")
    if _root and _root not in sys.path:
        sys.path.append(_root)
    from keyfall.recorder import start_from_env

    start_from_env()
