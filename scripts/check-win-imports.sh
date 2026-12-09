#!/usr/bin/env bash
# 実行ファイルが import する DLL を確かめる。
#
# 既定：serk-setup.exe が import する DLL が、KnownDLLs と API セット（api-ms-win-*）だけかを確かめる（#44）。
# serk-setup.exe は、利用者がダウンロードしたフォルダから昇格して動く。KnownDLLs に無い DLL を import すると、
# 起動のときに、同じフォルダに置かれた同じ名前の DLL を読み込む。KnownDLLs は System32 から読まれる。
#
# --deny <DLL>：指定した DLL を import していないことだけを確かめる（何回でも付けられる。#67）。
# serk-win-agent.exe と serk-approver.exe は WebView2 のローダー（WebView2Loader.dll）を画面を出すときだけ
# 動的に読み込むので、import に入っていないことをこれで確かめる。サービスのプロセスにローダーが読み込まれない
# ことも、これで保つ。
#
# 使い方: scripts/check-win-imports.sh [--deny <DLL>]... <exe>（MinGW-w64 の objdump が要る。OBJDUMP で変えられる）
set -euo pipefail

usage="使い方: $0 [--deny <DLL>]... <exe>"
deny=()
while [ $# -gt 0 ]; do
  case "$1" in
    --deny)
      # DLL の名前が無い・空・オプションの形（--deny --deny <exe> など）なら、検査せずに使い方のエラーにする
      if [ $# -lt 2 ] || [ -z "$2" ] || [ "${2#-}" != "$2" ]; then
        echo "$usage" >&2
        exit 2
      fi
      deny+=("$(printf '%s' "$2" | tr 'A-Z' 'a-z')")
      shift 2
      ;;
    -*) echo "$usage" >&2; exit 2 ;;
    *) break ;;
  esac
done
exe="${1:?$usage}"
objdump="${OBJDUMP:-x86_64-w64-mingw32-objdump}"

# Windows 11 の HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs にあるもの（小文字）
known="advapi32 clbcatq combase comdlg32 coml2 difxapi gdi32 gdiplus imagehlp imm32 kernel32 msctf msvcrt
normaliz nsi ole32 oleaut32 psapi rpcrt4 sechost setupapi shcore shell32 shlwapi user32 wldap32 ws2_32 ntdll"

# 解析の失敗と、一覧が空のときは、どちらも検査の失敗にする（プロセス置換では objdump の失敗が伝わらない）
dump="$("$objdump" -p "$exe")"
dlls="$(printf '%s\n' "$dump" | sed -n 's/^[[:space:]]*DLL Name: //p' | sort -fu)"
if [ -z "$dlls" ]; then
  echo "$exe: import の一覧を読めません" >&2
  exit 1
fi

bad=0
if [ ${#deny[@]} -gt 0 ]; then
  while read -r dll; do
    name="$(printf '%s' "$dll" | tr 'A-Z' 'a-z')"
    for d in "${deny[@]}"; do
      if [ "$name" = "$d" ]; then
        echo "$exe: import してはいけない DLL を import しています: $dll" >&2
        bad=1
      fi
    done
  done <<< "$dlls"
  [ "$bad" -eq 0 ] || exit 1
  echo "$exe: ${deny[*]} を import していません"
  exit 0
fi

while read -r dll; do
  name="$(printf '%s' "$dll" | tr 'A-Z' 'a-z')"
  base="${name%.dll}"
  case "$base" in
    api-ms-win-*|ext-ms-win-*) continue ;;
  esac
  if ! printf '%s\n' $known | grep -qx "$base"; then
    echo "KnownDLLs に無い DLL を import しています: $dll" >&2
    bad=1
  fi
done <<< "$dlls"

if [ "$bad" -ne 0 ]; then
  exit 1
fi
echo "$exe: import は KnownDLLs と API セットだけです"
