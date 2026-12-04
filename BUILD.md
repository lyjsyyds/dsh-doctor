# 构建说明

只用 Python 标准库运行；打包需要 PyInstaller，图标需要 Pillow。

## 依赖

```
python -m pip install pyinstaller pillow
```

本机实测版本：Python 3.14.4 / PyInstaller 6.22.3 / Pillow 12.x。

## 单目录版（推荐）

```
python -m PyInstaller --noconfirm --clean --onedir --console ^
  --name DSHDoctor ^
  --icon build/dshdoctor.ico ^
  --version-file build/version_info.txt ^
  --distpath build/verify --workpath build/work-ondir ^
  launcher.py
```

产物 `build/verify/DSHDoctor/DSHDoctor.exe` 与 `_internal\`，两者必须同目录。

## 单文件版

把 `--onedir` 换成 `--onefile`，`--distpath dist`：

```
python -m PyInstaller --noconfirm --clean --onefile --console ^
  --name DSHDoctor --icon build/dshdoctor.ico ^
  --version-file build/version_info.txt ^
  --distpath dist --workpath build/work ^
  launcher.py
```

## 两个坑

1. **不要加 `--specpath`**。spec 里的相对路径以 spec 所在目录为基准，加 `--specpath build` 会让 `--version-file build/version_info.txt` 解析成 `build\build\version_info.txt` 然后报 `FileNotFoundError`。
2. **单文件版在受限沙箱里跑不起来**。PyInstaller 启动器会给自解压的 `_MEI*` 临时目录重写 DACL，抹掉沙箱下发的写权限，解压 `VCRUNTIME140.dll` 就 `Permission denied`。装在正常用户目录下没有这个问题；需要在沙箱/受限环境里用，就用单目录版。

## 图标

`build/dshdoctor.ico` 已随仓库提供（16/24/32/48/64/128/256 多尺寸）。要改图标用 Pillow 生成多尺寸后保存为 ICO，源图可另存 `build/dshdoctor.png`。

## 校验

```
DSHDoctor.exe --version          # 应输出 DSH Doctor v1.0.0
DSHDoctor.exe env                # 打印探测到的安装/profile/数据目录
DSHDoctor.exe scan; echo %errorlevel%
DSHDoctor.exe fix --all --dry-run
```
