"""PyInstaller 打包入口（单文件 exe）。"""

import sys

from dshdoctor.main import main

if __name__ == "__main__":
    sys.exit(main())
