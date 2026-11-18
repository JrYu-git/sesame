#!/usr/bin/env python
"""入口：python run.py [命令]。

无参数时等价于一次 check（巡检）。
"""

from campusnet.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
