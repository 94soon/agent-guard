# shellcheck shell=sh
# Sourced with CASE set. Builds one directory per shell under $CASE, each holding
# an sh for the CLI's "#!/usr/bin/env sh", and sets $shells (dash, bash, and bash
# started as sh) and $utf8 (the installed UTF-8 locales to run beside C).
shells=
for shell in dash bash; do
  shell_bin=$(command -v "$shell" 2>/dev/null) || continue
  mkdir -p "$CASE/sh-$shell"
  case "$shell" in
    dash) ln -s "$shell_bin" "$CASE/sh-dash/sh" ;;
    bash)
      printf '#!%s\nexec %s "$@"\n' "$shell_bin" "$shell_bin" >"$CASE/sh-bash/sh"
      chmod +x "$CASE/sh-bash/sh"
      mkdir -p "$CASE/sh-bash-as-sh"
      ln -s "$shell_bin" "$CASE/sh-bash-as-sh/sh"
      shells="$shells bash-as-sh"
      ;;
  esac
  shells="$shells $shell"
done
[ -n "$shells" ] || { printf 'not ok - neither dash nor bash is installed\n'; exit 1; }
# Every UTF-8 locale of these two that is installed: bash reads a bracket
# expression by the collation of the locale, and the two differ.
utf8=
for locale in C.UTF-8 en_US.UTF-8; do
  [ "$(LC_ALL=$locale locale charmap 2>/dev/null)" != UTF-8 ] || utf8="$utf8 $locale"
done
# Failing those two, any UTF-8 locale that is installed.
if [ -z "$utf8" ]; then
  for locale in $(locale -a 2>/dev/null | grep -i 'utf-*8$'); do
    [ "$(LC_ALL=$locale locale charmap 2>/dev/null)" != UTF-8 ] || { utf8=" $locale"; break; }
  done
fi
[ -n "$utf8" ] || printf '# no UTF-8 locale is installed: only the C and no-locale rows run\n'
