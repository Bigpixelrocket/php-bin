#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/lib.sh"

PLATFORM="$(build_platform)"

# Linux binaries link glibc dynamically, so they can load the shared extensions,
# and everything else statically. The glibc 2.17 baseline (CentOS 7, Ubuntu
# 16.04) makes one binary run on every maintained glibc distribution; zig links
# against that version's symbols whatever glibc the build machine has. The target
# names the architecture rather than `native`, which would let zig use every
# instruction the build machine's CPU has (AVX2 or AVX-512 on CI runners) and
# crash older CPUs; a named architecture compiles for its baseline CPU (x86-64,
# ARMv8-A).
LINUX_GLIBC_BASELINE="2.17"
if [[ "$PLATFORM" == linux-* ]]; then
  export SPC_TARGET="${PLATFORM#linux-}-linux-gnu.$LINUX_GLIBC_BASELINE"
fi

# StaticPHP clones some sources from github.com with git (micro, imap, libjxl and
# others), which sends no token, so a clone fails whenever GitHub limits anonymous
# traffic. With GITHUB_TOKEN set, git sends it to github.com and nowhere else, the
# way actions/checkout does. It is the read-only token every build job holds and
# StaticPHP already sends to the GitHub API; a git configuration in the
# environment keeps it out of every process listing. git follows no redirect from
# github.com: after one it would add the header to its next requests to the new
# host, so a redirected clone fails instead.
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  if [[ ! "${GIT_CONFIG_COUNT:-0}" =~ ^[0-9]+$ ]]; then
    echo "GIT_CONFIG_COUNT must be a number, got: $GIT_CONFIG_COUNT" >&2
    exit 1
  fi
  git_config_index="${GIT_CONFIG_COUNT:-0}"
  export GIT_CONFIG_COUNT=$((git_config_index + 2))
  export "GIT_CONFIG_KEY_$git_config_index=http.https://github.com/.extraheader"
  export "GIT_CONFIG_VALUE_$git_config_index=AUTHORIZATION: basic $(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 | tr -d '\n')"
  export "GIT_CONFIG_KEY_$((git_config_index + 1))=http.https://github.com/.followRedirects"
  export "GIT_CONFIG_VALUE_$((git_config_index + 1))=false"
fi

# The publisher passes the full release tag, 8.4.5-1 for a rebuild; the build
# folder keeps that tag, and StaticPHP gets the PHP version without it.
BUILD_TARGET="${1:-8.4}"
# PHP_SOURCE=tag builds the exact php-src git tag instead of the php.net release
# tarball, so the upstream canary can build a patch, or the next branch's
# pre-release, before php.net announces it. Releases never set it: only a
# php.net tarball is ever published.
PHP_SOURCE="${PHP_SOURCE:-release}"
PHP_SOURCE_PIN=""
case "$PHP_SOURCE" in
  release)
    PHP_VERSION="$(php_source_version "$BUILD_TARGET")"
    # Pin an exact patch directly to its php.net tarball so StaticPHP does not
    # query releases/index.php (which caches unknown-version responses) or fall
    # back to a mirror that may not carry the archive yet. Branch-only targets
    # such as 8.4 stay unpinned so StaticPHP resolves their latest patch.
    if [[ "$PHP_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      PHP_SOURCE_PIN="php-src:https://www.php.net/distributions/php-$PHP_VERSION.tar.xz"
    fi
    ;;
  tag)
    if [[ ! "$BUILD_TARGET" =~ ^[0-9]+\.[0-9]+\.[0-9]+((alpha|beta|RC)[0-9]+)?$ ]]; then
      echo "PHP_SOURCE=tag needs an exact php-src tag version, got: $BUILD_TARGET" >&2
      exit 1
    fi
    PHP_VERSION="$BUILD_TARGET"
    PHP_SOURCE_PIN="php-src:https://github.com/php/php-src/archive/refs/tags/php-$PHP_VERSION.tar.gz"
    ;;
  *)
    echo "PHP_SOURCE must be release or tag, got: $PHP_SOURCE" >&2
    exit 1
    ;;
esac
STAGE="${2:-s4}"
STAGE_FILE="$PROJECT_ROOT/stages/$STAGE.txt"
# Only stages with a companion list build shared extensions; see its header.
SHARED_FILE="$PROJECT_ROOT/stages/$STAGE-shared.txt"
# Optional libraries StaticPHP would otherwise leave out; see its header.
LIBRARIES_FILE="$PROJECT_ROOT/stages/$STAGE-libs.txt"
SPC_BIN="${SPC_BIN:-$PROJECT_ROOT/.spc/spc}"
BUILD_DIR="$PROJECT_ROOT/.build/$BUILD_TARGET/$STAGE"

require_file "$STAGE_FILE"
if [[ ! -x "$SPC_BIN" ]]; then
  echo "StaticPHP is not installed at $SPC_BIN." >&2
  echo "Run scripts/install-spc.sh or set SPC_BIN." >&2
  exit 1
fi

mkdir -p "$BUILD_DIR"

# The branch's module list says what the build must produce and which stage
# extensions the branch does not build. A branch-only target such as 8.4 reads
# the 8.4 list, and a pre-release such as 8.6.0RC4 the 8.6 list.
PHP_MINOR="${PHP_VERSION%.*}"
if [[ "$PHP_VERSION" =~ ^[0-9]+\.[0-9]+$ ]]; then
  PHP_MINOR="$PHP_VERSION"
fi
MODULE_LIST="$PROJECT_ROOT/expected-modules/$PHP_MINOR.txt"

# DISCOVER_MODULE_LIST=<path> is how a new branch learns its module list. Every
# stage extension is tried, whatever any list says; an extension a compiler error
# names is left out, with every shared extension that requires it, and the build
# is retried. The list of what then built and passed the gate, plus a
# `!<extension>` line for each one left out, is written to <path>. Only the
# new-branch discovery and the canary set it; a release build never does.
DISCOVER_MODULE_LIST="${DISCOVER_MODULE_LIST:-}"
UNBUILT=""
if [[ -z "$DISCOVER_MODULE_LIST" && -f "$MODULE_LIST" ]]; then
  UNBUILT="$(module_list_unbuilt "$MODULE_LIST")"
fi

# A discovery can outlast one CI job, so it can run as several passes.
# DISCOVER_RESUME=<path> starts one from the extensions an earlier pass left out,
# one per line. DISCOVER_DEADLINE=<epoch seconds> ends a pass before a retry that
# would start after it: what was left out so far goes to
# <DISCOVER_MODULE_LIST>.pending and the build exits with status 75.
DISCOVER_RESUME="${DISCOVER_RESUME:-}"
DISCOVER_DEADLINE="${DISCOVER_DEADLINE:-}"
if [[ -n "$DISCOVER_RESUME$DISCOVER_DEADLINE" && -z "$DISCOVER_MODULE_LIST" ]]; then
  echo "DISCOVER_RESUME and DISCOVER_DEADLINE only apply with DISCOVER_MODULE_LIST." >&2
  exit 1
fi
if [[ -n "$DISCOVER_DEADLINE" && ! "$DISCOVER_DEADLINE" =~ ^[0-9]+$ ]]; then
  echo "DISCOVER_DEADLINE must be epoch seconds, got: $DISCOVER_DEADLINE" >&2
  exit 1
fi
if [[ -n "$DISCOVER_RESUME" ]]; then
  UNBUILT="$(awk 'NF' "$DISCOVER_RESUME" | LC_ALL=C sort -u)"
  if [[ -n "$UNBUILT" ]] && grep -Evxq '[a-z][a-z0-9_]*' <<< "$UNBUILT"; then
    echo "$DISCOVER_RESUME names an invalid extension." >&2
    exit 1
  fi
fi
LIBRARIES=""
if [[ -f "$LIBRARIES_FILE" ]]; then
  LIBRARIES="$(grep -Ev '^[[:space:]]*(#|$)' "$LIBRARIES_FILE" | paste -sd, -)"
fi
FULL_SHARED_ROWS=""
if [[ -f "$SHARED_FILE" ]]; then
  FULL_SHARED_ROWS="$(read_shared_extensions "$SHARED_FILE")"
fi

# Print the lines of a stage list whose extension is not unbuilt; comments stay.
without_unbuilt() {
  awk -v unbuilt="${UNBUILT//$'\n'/,}" '
    BEGIN { split(unbuilt, names, ","); for (i in names) skip[names[i]] = 1 }
    { line = $0; sub(/#.*/, "", line); split(line, words, " ") }
    !((1 in words) && (words[1] in skip))
  ' "$1"
}

# Set the static and shared extensions to build: the stage lists minus every
# unbuilt extension. The filtered shared list is the one the gate verifies and
# package.sh ships; a kept extension that requires an unbuilt one fails it.
select_build_sets() {
  EXTENSIONS="$(without_unbuilt "$STAGE_FILE" | grep -Ev '^[[:space:]]*(#|$)' | paste -sd, -)"
  SHARED_ROWS=""
  SHARED_EXTENSIONS=""
  if [[ -f "$SHARED_FILE" ]]; then
    without_unbuilt "$SHARED_FILE" > "$BUILD_DIR/shared-extensions.txt"
    SHARED_ROWS="$(read_shared_extensions "$BUILD_DIR/shared-extensions.txt")"
    SHARED_EXTENSIONS="$(cut -f1 <<< "$SHARED_ROWS" | paste -sd, -)"
  fi
}

# Add extensions to the unbuilt set, with every shared extension that requires
# one of them, directly or through another.
add_unbuilt() {
  local name requires dependency changed=1

  UNBUILT="$(printf '%s\n' "$UNBUILT" "$@" | awk 'NF' | LC_ALL=C sort -u)"
  while (( changed )); do
    changed=0
    while IFS=$'\t' read -r name _ _ requires _; do
      if [[ -z "$name" || "$requires" == "-" ]] || grep -Fqx "$name" <<< "$UNBUILT"; then
        continue
      fi
      for dependency in ${requires//,/ }; do
        if grep -Fqx "$dependency" <<< "$UNBUILT"; then
          UNBUILT="$(printf '%s\n' "$UNBUILT" "$name" | awk 'NF' | LC_ALL=C sort -u)"
          changed=1
          break
        fi
      done
    done <<< "$FULL_SHARED_ROWS"
  done
}

print_failure_logs() {
  local log_file

  for log_file in \
    "$BUILD_DIR/log/spc.output.log" \
    "$BUILD_DIR/log/spc.shell.log"
  do
    if [[ -f "$log_file" ]]; then
      echo "Sanitized tail of ${log_file#"$PROJECT_ROOT/"}:" >&2
      tail -n 300 "$log_file" \
        | sed -E \
          -e 's/(Authorization:[[:space:]]*Bearer[[:space:]]+)[^"[:space:]]+/\1[REDACTED]/g' \
          -e 's/gh[a-zA-Z]_[A-Za-z0-9_]+/[REDACTED]/g' \
          -e 's/github_pat_[A-Za-z0-9_]+/[REDACTED]/g' >&2
    fi
  done
}

# Print where fetch_pinned_sources keeps a pin's verified archive, relative to the
# build folder. StaticPHP reads the archive type from the file name, which a
# GitHub API tarball URL does not carry.
pinned_source_file() {
  local source="${1%%:*}" url="${1#*:}"

  case "$url" in
    https://api.github.com/repos/*/tarball/*) echo "pinned/$source.tar.gz" ;;
    *) echo "pinned/$source-${url##*/}" ;;
  esac
}

# Download every shared-extension pin that carries a sha256= digest into pinned/,
# and fail unless its bytes match the digest; craft_file points StaticPHP at the
# verified file instead of the URL. StaticPHP fetches a pinned URL without a
# token, so a GitHub-hosted pin would fail every build whenever GitHub limits
# anonymous downloads. Here a github.com or api.github.com URL gets GITHUB_TOKEN,
# which every build job holds read-only; no other host is sent it, and curl drops
# it when GitHub redirects the download to another host. curl retries transient
# failures with exponential backoff. An archive verified by an earlier attempt is
# kept.
fetch_pinned_sources() {
  local pin digest url file actual
  local curl_args=(--fail --silent --show-error --location --proto "=https"
    --retry 5 --retry-all-errors --connect-timeout 30)

  while IFS=$'\t' read -r _ _ _ _ pin digest; do
    if [[ -z "$pin" || "$pin" == "-" || "$digest" == "-" ]]; then
      continue
    fi
    url="${pin#*:}"
    file="$(pinned_source_file "$pin")"
    if [[ -f "$file" && "$(sha256_of "$file")" == "$digest" ]]; then
      continue
    fi
    mkdir -p pinned && rm -f "$file" "$file.part" || return 1
    if [[ -n "${GITHUB_TOKEN:-}" && "$url" =~ ^https://(api\.)?github\.com/ ]]; then
      # From a file, so the token never appears in a process listing.
      curl "${curl_args[@]}" -H @<(printf 'Authorization: Bearer %s\n' "$GITHUB_TOKEN") \
        -o "$file.part" "$url" || return 1
    else
      curl "${curl_args[@]}" -o "$file.part" "$url" || return 1
    fi
    actual="$(sha256_of "$file.part")"
    if [[ "$actual" != "$digest" ]]; then
      rm -f "$file.part"
      echo "${pin%%:*} from $url has SHA-256 $actual, not its pinned $digest." >&2
      return 1
    fi
    mv "$file.part" "$file" || return 1
    echo "Verified ${pin%%:*} against its pinned SHA-256 digest."
  done <<< "$SHARED_ROWS"
}

# The compiled-in php.ini path points below /dev/null, which can never be a
# directory, so a stray system php.ini is never read; each install's own
# bin/php.ini beside the binary is found first. No scan directory is compiled
# in either, which keeps PHP_INI_SCAN_DIR as the only way to add one.
# ac_cv_header_unix_h stops configure from picking up c-client's unix.h, which
# would otherwise leave HAVE_UNIX_H in the shipped php_config.h and break
# user-built extensions.
# with_mhash answers configure's --with-mhash, which StaticPHP has no option for:
# the mhash functions wrap PHP's own hash extension, and older applications, such
# as those that send mail through SwiftMailer, still call them.
# configure tests for libzip's zip_compression_method_supported() by linking it
# without liblzma, which libzip needs for XZ, so it would take libzip for one older
# than 1.7 and leave out ZipArchive::isCompressionMethodSupported().
# StaticPHP's craft command only forwards string-valued options like retry.
craft_file() {
  cat <<EOF
php-version: "${PHP_VERSION%%[!0-9.]*}"
extensions: $EXTENSIONS
EOF
  if [[ -n "$SHARED_EXTENSIONS" ]]; then
    echo "shared-extensions: $SHARED_EXTENSIONS"
  fi
  if [[ -n "$LIBRARIES" ]]; then
    echo "libs: $LIBRARIES"
  fi
  cat <<EOF
sapi: cli
debug: false
build-options:
  with-clean: false
  with-suggested-libs: false
  with-suggested-exts: false
  no-strip: false
  with-config-file-path: "/dev/null/php-bin"
  with-config-file-scan-dir: ""
download-options:
  retry: "5"
EOF
  # Stages without a shared list leave SHARED_ROWS empty, which awk still
  # reads as one blank record; NF skips it.
  if [[ -n "$PHP_SOURCE_PIN" ]] \
    || awk -F '\t' 'NF && $5 != "-" { found = 1 } END { exit !found }' <<< "$SHARED_ROWS"; then
    echo "  custom-url:"
    if [[ -n "$PHP_SOURCE_PIN" ]]; then
      printf '    - "%s"\n' "$PHP_SOURCE_PIN"
    fi
    while IFS=$'\t' read -r _ _ _ _ pin digest; do
      if [[ -z "$pin" || "$pin" == "-" ]]; then
        continue
      elif [[ "$digest" == "-" ]]; then
        printf '    - "%s"\n' "$pin"
      else
        printf '    - "%s:file://%s"\n' "${pin%%:*}" "$BUILD_DIR/$(pinned_source_file "$pin")"
      fi
    done <<< "$SHARED_ROWS"
  fi
  echo "extra-env:"
  if [[ "$PLATFORM" == macos-* ]]; then
    echo '  MACOSX_DEPLOYMENT_TARGET: "26.0"'
  else
    if [[ "$PHP_SOURCE" == "tag" ]]; then
      # Tag archives leave Bison to generate the Zend parsers. Its line directives
      # otherwise put absolute paths in the installed PHP headers. On macOS,
      # StaticPHP sets YACC to Homebrew's yacc.
      echo '  YACC: "bison --no-lines"'
    fi
    # zig carries current glibc headers whatever version it links against, so a
    # configure check for a declaration finds functions glibc 2.17 lacks. These
    # are the ones a shipped extension uses (excimer); it has fallbacks for both.
    echo '  ac_cv_have_decl_gettid: "no"'
    echo '  ac_cv_have_decl_pthread_attr_setsigmask_np: "no"'
    # StaticPHP's Linux configure command passes Libtool's --with-pic, which PHP
    # 8.6's configure rejects as obsolete; --enable-pic is the same setting under
    # its new name. This is StaticPHP's own command (config/env.ini in the
    # version .spc-version pins) with only that flag changed, so recheck it when
    # StaticPHP changes. Earlier branches keep StaticPHP's command untouched.
    #
    # PHP 8.6's poll API uses epoll_pwait2 (glibc 2.35) when configure finds it,
    # and its check accepts a declaration alone, which zig's headers always have;
    # the binary would then not link. With both answers no, it uses epoll_wait,
    # its own fallback. Earlier branches never check for it.
    if (( PHP_MAJOR > 8 || (PHP_MAJOR == 8 && PHP_MINOR_NUMBER >= 6) )); then
      echo '  SPC_CMD_PREFIX_PHP_CONFIGURE: "./configure --prefix= --with-valgrind=no --disable-shared --enable-static --disable-all --disable-phpdbg --enable-pic"'
      echo '  ac_cv_func_epoll_pwait2: "no"'
      echo '  ac_cv_have_decl_epoll_pwait2: "no"'
    fi
  fi
  cat <<EOF
  ac_cv_func_memset_s: "no"
  ac_cv_header_unix_h: "no"
  with_mhash: "yes"
  ac_cv_lib_zip_zip_compression_method_supported: "yes"
craft-options:
  download: $1
  build: $2
EOF
}

# Remove every php-src/ext directory that holds no config*.m4. Such a directory
# is not an extension PHP's build can configure: upstream leaves test folders
# behind when an extension moves out of core (ext/imap/tests since 8.4.27 and
# 8.5.12), and keeps Windows-only and template directories there. StaticPHP
# skips extracting a PECL source into a directory that already exists, so a
# leftover folder would otherwise hide the extension it should become.
remove_unconfigurable_extension_dirs() {
  local dir

  for dir in source/php-src/ext/*/; do
    if ! compgen -G "${dir}config*.m4" > /dev/null; then
      echo "Removing ${dir%/}: it holds no config*.m4."
      rm -rf "$dir" || return 1
    fi
  done
}

# Apply this branch's php-src patches from patches/php-src/<branch>/, in name
# order, before StaticPHP runs buildconf, so a patch to build/*.m4 reaches
# configure. Each is a backport of an upstream php-src commit that a branch
# released before it needs, or, with its header saying so, a local fix kept
# until upstream has one; every other branch has no directory and applies
# nothing. A patch already in the source, as when StaticPHP reuses an extracted
# tree, is left as it is; one that does not apply stops the build.
apply_php_src_patches() {
  local patch_dir="$PROJECT_ROOT/patches/php-src/$PHP_MINOR" file

  [[ -d "$patch_dir" ]] || return 0
  for file in "$patch_dir"/*.patch; do
    [[ -f "$file" ]] || continue
    if (cd source/php-src && patch -p1 --dry-run --silent --force --reverse < "$file") > /dev/null 2>&1; then
      echo "php-src patch ${file#"$PROJECT_ROOT/"} is already applied."
      continue
    fi
    if ! (cd source/php-src && patch -p1 --forward --silent --force < "$file"); then
      echo "php-src patch ${file#"$PROJECT_ROOT/"} does not apply to PHP $PHP_VERSION." >&2
      return 1
    fi
    echo "Applied php-src patch ${file#"$PROJECT_ROOT/"}."
  done
}

# StaticPHP's default micro patch list for this platform; an SPC_MICRO_PATCHES
# already in the environment replaces it. Only the CLI is built, but the patches
# still touch php-src (macos_iconv fixes iconv detection against the bundled
# libiconv).
if [[ "$PLATFORM" == macos-* ]]; then
  MICRO_PATCHES="${SPC_MICRO_PATCHES-cli_checks,macos_iconv}"
else
  MICRO_PATCHES="${SPC_MICRO_PATCHES-cli_checks,disable_huge_page}"
fi
IFS=. read -r PHP_MAJOR PHP_MINOR_NUMBER _ <<< "${PHP_VERSION%%[!0-9.]*}"
# Micro patch files carry the branch they target as <major><minor>, 84 for 8.4.
PHP_BRANCH_NUMBER="$PHP_MAJOR$PHP_MINOR_NUMBER"

# Print the micro patches to apply, as exact file names. StaticPHP picks each
# patch from a version table that ends at the newest branch it knows and falls
# back to the oldest file for any newer branch, which then fails to apply. Each
# patch is resolved here instead: its newest file not newer than this branch that
# applies cleanly to this source. A patch with no such file is skipped, and the
# build and module gates decide whether the result is sound.
resolve_micro_patches() {
  local name file version chosen
  local patches_dir="source/php-src/sapi/micro/patches"
  local resolved=()

  for name in ${MICRO_PATCHES//,/ }; do
    chosen=""
    while IFS= read -r file; do
      if [[ "$file" != "$name.patch" ]]; then
        version="${file#"${name}_"}"
        version="${version%.patch}"
        if [[ ! "$version" =~ ^[0-9]+$ ]] || (( 10#$version > 10#$PHP_BRANCH_NUMBER )); then
          continue
        fi
      fi
      if (cd source/php-src && patch -p1 --dry-run --silent --force < "sapi/micro/patches/$file") > /dev/null 2>&1; then
        chosen="${file%.patch}"
        break
      fi
    done < <(find "$patches_dir" -maxdepth 1 \( -name "$name.patch" -o -name "${name}_*.patch" \) -exec basename {} \; | sort -rV)
    if [[ -n "$chosen" ]]; then
      resolved+=("$chosen")
    else
      echo "Skipping micro patch $name: no version of it applies to PHP $PHP_VERSION." >&2
    fi
  done
  (IFS=,; echo "${resolved[*]+"${resolved[*]}"}")
}

# Install the zig archive install-spc.sh pinned and verified into this build,
# where StaticPHP looks for its compiler. A zig left by an earlier build, or an
# archive of another version in downloads/, is replaced, since StaticPHP would
# otherwise reuse it.
install_pinned_zig() {
  local arch="${PLATFORM#linux-}" pin archive expected version

  pin="$(pinned_download "zig-$arch-linux-[0-9.]+\\.tar\\.xz")" || return 1
  IFS=$'\t' read -r archive expected <<< "$pin"
  require_file "$PROJECT_ROOT/.spc/$archive" || return 1
  if [[ "$(sha256_of "$PROJECT_ROOT/.spc/$archive")" != "$expected" ]]; then
    echo "$PROJECT_ROOT/.spc/$archive does not match its pin; run scripts/install-spc.sh." >&2
    return 1
  fi
  version="${archive##*-linux-}"
  version="${version%.tar.xz}"
  rm -rf "pkgroot/$arch-linux/zig" \
    && find downloads -maxdepth 1 -name "zig-$arch-linux-*" ! -name "$archive" -exec rm -rf {} + 2> /dev/null
  "$SPC_BIN" install-pkg "zig-$arch-linux" --custom-url "zig-$arch-linux:file://$PROJECT_ROOT/.spc/$archive" \
    || return 1
  if [[ "$("pkgroot/$arch-linux/zig/zig" version)" != "$version" ]]; then
    echo "StaticPHP did not install the pinned zig $version." >&2
    return 1
  fi
  echo "Using pinned zig $version."
}

# Put a static libcrypt.a in buildroot/lib whose crypt() always fails. imap's
# c-client links -lcrypt for one caller, the check of a local Unix password when
# c-client serves IMAP itself, which PHP's client-only imap extension never
# reaches; PHP's own crypt() is its bundled implementation. glibc 2.17 ships
# libcrypt.so.1 while Fedora and Arch ship only libxcrypt's libcrypt.so.2, so
# linking any shared libcrypt would break the binary on one or the other.
install_crypt_stub() {
  local arch="${PLATFORM#linux-}" zig="$BUILD_DIR/pkgroot/${PLATFORM#linux-}-linux/zig/zig"

  mkdir -p buildroot/lib "$BUILD_DIR/crypt-stub" || return 1
  cat > "$BUILD_DIR/crypt-stub/crypt.c" <<'C'
#include <errno.h>
#include <stddef.h>

char *crypt(const char *key, const char *salt)
{
    (void) key;
    (void) salt;
    errno = ENOSYS;
    return NULL;
}
C
  "$zig" cc -target "$arch-linux-gnu.$LINUX_GLIBC_BASELINE" -fPIC -Os \
    -c "$BUILD_DIR/crypt-stub/crypt.c" -o "$BUILD_DIR/crypt-stub/crypt.o" \
    && rm -f buildroot/lib/libcrypt.a \
    && "$zig" ar rcs buildroot/lib/libcrypt.a "$BUILD_DIR/crypt-stub/crypt.o"
}

# Replace every symlink in buildroot that resolves into source/ with a copy of
# its file. StaticPHP installs c-client with `cp -rf c-client/*.h`; c-client's
# build made those absolute symlinks into source/imap, and GNU cp copies the
# links where macOS cp copies the files. A discovery retry deletes source/ and
# StaticPHP then skips imap as installed, since it checks only libc-client.a, so
# PHP's configure would meet dangling headers. Without a source/ there is
# nothing to replace: an earlier attempt already did it.
replace_links_into_source() {
  local source_dir link target

  [[ -d source ]] || return 0
  source_dir="$(cd source && pwd -P)" || return 1
  while IFS= read -r -d '' link; do
    target="$(readlink -f "$link")" || return 1
    if [[ "$target" == "$source_dir/"* ]]; then
      cp --remove-destination "$target" "$link" || return 1
    fi
  done < <(find buildroot -type l -print0)
}

# Build the libraries zig cannot compile as StaticPHP's Linux recipes expect on
# their own, each with only the allowance it needs, before the main build, which
# then finds them installed and skips them.
#
# imap's c-client calls undeclared functions (safe_flock). GCC, which those
# recipes were written for, warned; zig's clang rejects the call, and StaticPHP's
# own macOS imap build gives clang the same allowance. It is scoped to c-client
# because configure scripts such as PostgreSQL's require the compiler to reject
# undeclared calls. OpenSSL is built first, without it, so c-client still builds
# with SSL as it would in the main build.
#
# libde265, the HEIC decoder imagick uses, picks AVX2 and AVX-512 kernels with
# __builtin_cpu_supports, which needs GCC's or LLVM's CPU-detection runtime;
# zig's runtime has none, so the library cannot link. Defining both builtins away
# means no AVX instruction ever runs. The SSE4.1 kernels are chosen at runtime
# from cpuid, so a CPU with SSE4.1 uses them and an older x86_64 CPU uses the
# plain C kernels. The definitions hold no spaces because StaticPHP's zig wrapper
# splits SPC_COMPILER_EXTRA on them.
build_libraries_alone() {
  local extensions=",$EXTENSIONS,${SHARED_EXTENSIONS:+$SHARED_EXTENSIONS,}"
  local libraries=imap

  if [[ "$extensions" == *",imap,"* ]]; then
    if [[ "$extensions" == *",openssl,"* ]]; then
      "$SPC_BIN" build:libs openssl || return 1
      libraries="openssl,imap"
    fi
    SPC_COMPILER_EXTRA="${SPC_COMPILER_EXTRA:+$SPC_COMPILER_EXTRA }-Wno-error=implicit-function-declaration -Wno-error=incompatible-function-pointer-types" \
      "$SPC_BIN" build:libs "$libraries" || return 1
    replace_links_into_source || return 1
  fi
  if [[ "$PLATFORM" == linux-x86_64 && "$extensions" == *",imagick,"* ]]; then
    SPC_COMPILER_EXTRA="${SPC_COMPILER_EXTRA:+$SPC_COMPILER_EXTRA }-D__builtin_cpu_init()=(void)0 -D__builtin_cpu_supports(feature)=0" \
      "$SPC_BIN" build:libs libde265 || return 1
  fi
}

# Each step runs on its own: inside `if ! ( ... )` bash ignores `set -e`, so a
# failed step would otherwise fall through to the next one.
run_staticphp() {
  local micro_patches

  cd "$BUILD_DIR" \
    && fetch_pinned_sources \
    && { [[ "$PLATFORM" != linux-* ]] || { install_pinned_zig && install_crypt_stub; }; } \
    && "$SPC_BIN" doctor \
    && "$SPC_BIN" craft craft-download.yml \
    && { [[ "$PLATFORM" != linux-* ]] || build_libraries_alone; } \
    && "$SPC_BIN" extract php-src,micro \
    && remove_unconfigurable_extension_dirs \
    && apply_php_src_patches \
    && micro_patches="$(resolve_micro_patches)" \
    && echo "Micro patches: ${micro_patches:-none}" \
    && SPC_MICRO_PATCHES="$micro_patches" "$SPC_BIN" craft craft-build.yml
}

# Put the build back to before php-src was extracted, keeping every library
# already built: StaticPHP skips a library installed in buildroot, so a retry
# only rebuilds PHP and its extensions.
reset_php_build() {
  rm -rf "$BUILD_DIR/source" "$BUILD_DIR/buildroot/modules" \
    "$BUILD_DIR/buildroot/include/php" "$BUILD_DIR/buildroot/lib/php"
  rm -f "$BUILD_DIR"/buildroot/bin/php* "$BUILD_DIR"/buildroot/lib/libphp*
}

# Print the libraries StaticPHP resolved for the last attempt, as it logged them.
attempt_libraries() {
  sed -n 's/^.*\[I\] Libraries ([0-9]*):[[:space:]]*//p' "$BUILD_DIR/log/spc.output.log" 2> /dev/null | head -n 1
}

attempt=1
# The library set the installed libraries were built for. Leaving an extension out
# can shrink it, and a library built while another was present may still link
# against it, as libcurl does against libssh2.
built_libraries=""
while true; do
  if (( attempt > 1 )) && [[ -n "$DISCOVER_DEADLINE" ]] && (( $(date +%s) >= DISCOVER_DEADLINE )); then
    awk 'NF' <<< "$UNBUILT" > "$DISCOVER_MODULE_LIST.pending"
    echo "Discovery reached its deadline before attempt $attempt; the next pass resumes from what it left out."
    exit 75
  fi
  select_build_sets
  craft_file true false > "$BUILD_DIR/craft-download.yml"
  craft_file false true > "$BUILD_DIR/craft-build.yml"
  if (run_staticphp); then
    break
  fi
  print_failure_logs
  if [[ -z "$DISCOVER_MODULE_LIST" ]]; then
    exit 1
  fi
  libraries="$(attempt_libraries)"
  built_libraries="${built_libraries:-$libraries}"
  # Every retry leaves out at least one more extension the build tried, or
  # rebuilds the libraries for a set they were not built for, which happens once
  # per set; so the loop ends with a build that passes or an error naming nothing.
  tried="$EXTENSIONS${SHARED_EXTENSIONS:+,$SHARED_EXTENSIONS}"
  # StaticPHP builds what a tried extension depends on even when it was left out;
  # its own table says which tried extensions pulled such a dependency back in.
  "$SPC_BIN" dev:extensions "$tried" > "$BUILD_DIR/extension-dependencies.txt"
  culprits="$("$SCRIPT_DIR/attribute-build-failure" \
    --log-dir "$BUILD_DIR/log" \
    --extensions "$tried" \
    --unbuilt "${UNBUILT//$'\n'/,}" \
    --dependencies "$BUILD_DIR/extension-dependencies.txt")"
  if [[ -z "$culprits" && "$libraries" != "$built_libraries" ]]; then
    # Nothing to leave out, but the libraries were built for a larger set: rebuild
    # them for this one and retry the same extensions.
    echo "Attempt $attempt: no extension to leave out, and the libraries were built for another library set. Rebuilding them."
    rm -rf "$BUILD_DIR/buildroot"
    reset_php_build
    built_libraries="$libraries"
    attempt=$((attempt + 1))
    continue
  fi
  if [[ -z "$culprits" ]]; then
    echo "The build failed and no compiler error names an extension it could leave out." >&2
    exit 1
  fi
  echo "Attempt $attempt: leaving out $(paste -sd, - <<< "$culprits"): it does not compile on PHP $PHP_VERSION. Retrying."
  # The names are validated extension identifiers, one per line.
  # shellcheck disable=SC2086
  add_unbuilt $culprits
  reset_php_build
  attempt=$((attempt + 1))
done

PHP_BIN="$BUILD_DIR/buildroot/bin/php"
if [[ ! -x "$PHP_BIN" ]]; then
  echo "Build completed without the expected executable: $PHP_BIN" >&2
  exit 1
fi

# Fail unless a Linux binary or shared object is built for this machine's
# architecture, needs no shared library besides glibc's own, and needs no glibc
# symbol newer than the baseline, so it runs on every glibc distribution from
# that version on. A copy of libstdc++, libgcc_s, or any other library a
# distribution may lack, or ship in another version, fails it. readelf translates
# the labels matched here, so every readelf call runs in the C locale.
verify_linux_elf() {
  local file="$1" label="$2" machine library version newest

  case "$PLATFORM" in
    linux-x86_64) machine="Advanced Micro Devices X86-64" ;;
    linux-aarch64) machine="AArch64" ;;
  esac
  if ! LC_ALL=C readelf -h "$file" | grep -Eq "^[[:space:]]*Machine:[[:space:]]+$machine\$"; then
    echo "$label is not built for $PLATFORM." >&2
    return 1
  fi
  while IFS= read -r library; do
    case "$library" in
      libc.so.6 | libm.so.6 | libdl.so.2 | libpthread.so.0 | librt.so.1 \
        | libresolv.so.2 | libutil.so.1 | ld-linux-x86-64.so.2 | ld-linux-aarch64.so.1) ;;
      *)
        echo "$label needs a shared library outside glibc: $library" >&2
        return 1
        ;;
    esac
  done < <(LC_ALL=C readelf -d -W "$file" | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p')
  # The version needs section names each library version the file links against.
  while IFS= read -r version; do
    if [[ ! "$version" =~ ^GLIBC_[0-9]+(\.[0-9]+)+$ ]]; then
      echo "$label needs a symbol version outside public glibc: $version" >&2
      return 1
    fi
    newest="$(printf '%s\n' "$LINUX_GLIBC_BASELINE" "${version#GLIBC_}" | sort -V | tail -n 1)"
    if [[ "$newest" != "$LINUX_GLIBC_BASELINE" ]]; then
      echo "$label needs $version, newer than the glibc $LINUX_GLIBC_BASELINE baseline." >&2
      return 1
    fi
  done < <(LC_ALL=C readelf -V -W "$file" | awk '
    /^Version needs section/ { needs = 1; next }
    /^Version [a-z]+ section/ { needs = 0 }
    needs { for (i = 1; i < NF; i++) if ($i == "Name:") print $(i + 1) }
  ' | LC_ALL=C sort -u)
}

# Fail unless every unversioned symbol a Linux shared extension leaves undefined
# is defined by bin/php or by a shared extension it requires. A shared object may
# link with undefined symbols, so a call to a glibc function newer than the
# baseline, which configure found declared in zig's current glibc headers, links
# cleanly and only fails when an older glibc loads it. Weak references are
# allowed, since they resolve to null when absent.
verify_linux_symbols_resolve() {
  local so_file="$1" label="$2" requires="$3" provided="$4" dependency missing

  for dependency in ${requires//,/ }; do
    if [[ "$dependency" != "-" ]]; then
      elf_defined_symbols "$(dirname "$so_file")/$dependency.so" >> "$provided"
    fi
  done
  missing="$(comm -23 \
    <(elf_required_symbols "$so_file" | LC_ALL=C sort -u) \
    <(LC_ALL=C sort -u "$provided"))"
  if [[ -n "$missing" ]]; then
    echo "$label needs symbols neither bin/php nor its required extensions define, such as glibc functions newer than $LINUX_GLIBC_BASELINE:" >&2
    printf '  %s\n' "${missing//$'\n'/$'\n'  }" >&2
    return 1
  fi
}

"$PHP_BIN" -v
"$PHP_BIN" -r 'exit(PHP_SAPI === "cli" ? 0 : 1);'
if [[ "$PLATFORM" == macos-* ]]; then
  [ "$(lipo -archs "$PHP_BIN")" = "arm64" ]

  MINIMUM_MACOS_VERSION="$(vtool -show-build "$PHP_BIN" | awk '$1 == "minos" { print $2; exit }')"
  if [[ "$MINIMUM_MACOS_VERSION" != "26.0" ]]; then
    echo "Expected a macOS 26.0 minimum, got: ${MINIMUM_MACOS_VERSION:-unknown}" >&2
    exit 1
  fi
  echo "Verified macOS minimum: $MINIMUM_MACOS_VERSION"
else
  case "$PLATFORM" in
    linux-x86_64) INTERPRETER="/lib64/ld-linux-x86-64.so.2" ;;
    linux-aarch64) INTERPRETER="/lib/ld-linux-aarch64.so.1" ;;
  esac
  if ! LC_ALL=C readelf -l -W "$PHP_BIN" | grep -Fq "[Requesting program interpreter: $INTERPRETER]"; then
    echo "Expected $PHP_BIN to load through glibc's $INTERPRETER." >&2
    exit 1
  fi
  verify_linux_elf "$PHP_BIN" "$PHP_BIN"
  echo "Verified glibc $LINUX_GLIBC_BASELINE baseline: $PHP_BIN"
fi

# A discovered list is exactly what built: the static modules plus every
# default-on shared extension, and a `!` line for each extension left out. The
# gate below then verifies the build against it like any other list.
if [[ -n "$DISCOVER_MODULE_LIST" ]]; then
  default_on=()
  while IFS=$'\t' read -r name state loader _ _; do
    if [[ "$state" == "on" ]]; then
      default_on+=(-d "$loader=$name")
    fi
  done <<< "$SHARED_ROWS"
  {
    "$PHP_BIN" -n -d "extension_dir=$BUILD_DIR/buildroot/modules" ${default_on[@]+"${default_on[@]}"} -m \
      | normalize_modules
    awk 'NF { print "!" $0 }' <<< "$UNBUILT"
  } > "$DISCOVER_MODULE_LIST"
  MODULE_LIST="$DISCOVER_MODULE_LIST"
  echo "Discovered module list for PHP $PHP_MINOR:"
  cat "$MODULE_LIST"
fi

# Run PHP with no php.ini and the given extension loader flags, failing unless
# it exits cleanly with no output at all, so startup warnings cannot pass.
run_php_silently() {
  local output

  if ! output="$("$PHP_BIN" -n -d display_startup_errors=1 -d display_errors=1 "$@" 2>&1)"; then
    printf '%s\n' "$output" >&2
    return 1
  fi
  if [[ -n "$output" ]]; then
    printf 'Unexpected PHP output with %s:\n%s\n' "$*" "$output" >&2
    return 1
  fi
}

# Print, on one line, the -d flags that load one shared extension after its
# declared requirements.
shared_extension_flags() {
  local name="$1"
  local requires dependency

  requires="$(awk -F '\t' -v name="$name" '$1 == name { print $4 }' <<< "$SHARED_ROWS")"
  {
    if [[ "$requires" != "-" ]]; then
      for dependency in ${requires//,/ }; do
        awk -F '\t' -v name="$dependency" '$1 == name { printf "-d %s=%s ", $3, $1 }' <<< "$SHARED_ROWS"
      done
    fi
    awk -F '\t' -v name="$name" '$1 == name { printf "-d %s=%s", $3, $1 }' <<< "$SHARED_ROWS"
  }
  echo
}

# The module gate for a build with shared extensions:
# - php -n -m is exactly the static set (expected modules minus default-on);
# - static plus every default-on .so is exactly the expected module list;
# - every .so loads alone (with only its declared requirements) and cleanly;
# - declared requirements equal the extension's own required shared dependencies;
# - every off-by-default extension reports a stable version;
# - every .so links only system libraries and targets macOS 26.0, or, on Linux,
#   needs only glibc no newer than the baseline;
# - the shipped php_config.h does not define HAVE_UNIX_H.
verify_shared_extensions() {
  local expected_file="$1"
  local modules_dir="$BUILD_DIR/buildroot/modules"
  local gate_dir="$BUILD_DIR/gate"
  local name state loader requires _pin so_file version
  local dependency declared library install_name minimum
  local flags=()
  local default_flags=()

  rm -rf "$gate_dir"
  mkdir -p "$gate_dir"

  cut -f1 <<< "$SHARED_ROWS" | LC_ALL=C sort > "$gate_dir/listed.txt"
  find "$modules_dir" -maxdepth 1 -name '*.so' -exec basename {} .so \; \
    | LC_ALL=C sort > "$gate_dir/built.txt"
  if ! diff -u "$gate_dir/listed.txt" "$gate_dir/built.txt" >&2; then
    echo "Built shared extensions differ from ${SHARED_FILE#"$PROJECT_ROOT/"}." >&2
    return 1
  fi

  awk -F '\t' '$2 == "on" { print $1 }' <<< "$SHARED_ROWS" > "$gate_dir/default-on.txt"
  module_list_modules "$expected_file" \
    | grep -Fvx -f "$gate_dir/default-on.txt" > "$gate_dir/static-expected.txt"
  "$PHP_BIN" -n -m > "$gate_dir/static-actual.txt"
  echo "Checking the static module set:"
  "$SCRIPT_DIR/compare-modules.sh" "$gate_dir/static-actual.txt" "$gate_dir/static-expected.txt" exact

  while IFS=$'\t' read -r name state loader requires _pin; do
    if [[ "$state" == "on" ]]; then
      default_flags+=(-d "$loader=$name")
    fi
  done <<< "$SHARED_ROWS"
  run_php_silently -d "extension_dir=$modules_dir" "${default_flags[@]}" -r ''
  "$PHP_BIN" -n -d "extension_dir=$modules_dir" "${default_flags[@]}" -m > "$gate_dir/default-actual.txt"
  echo "Checking static plus default-on shared modules:"
  "$SCRIPT_DIR/compare-modules.sh" "$gate_dir/default-actual.txt" "$expected_file" exact

  # The PHP snippets below read $argv, which the shell must not expand.
  # shellcheck disable=SC2016
  while IFS=$'\t' read -r name state loader requires _pin; do
    so_file="$modules_dir/$name.so"
    read -r -a flags <<< "$(shared_extension_flags "$name")"
    run_php_silently -d "extension_dir=$modules_dir" "${flags[@]}" \
      -r 'exit(extension_loaded($argv[1]) ? 0 : 1);' -- "$name"

    "$PHP_BIN" -n -d "extension_dir=$modules_dir" "${flags[@]}" -r '
      foreach ((new ReflectionExtension($argv[1]))->getDependencies() as $dependency => $kind) {
        if ($kind === "Required") {
          echo strtolower($dependency), "\n";
        }
      }
    ' -- "$name" > "$gate_dir/dependencies.txt"
    declared=",${requires/#-/},"
    while IFS= read -r dependency; do
      if grep -Fqx "$dependency" "$gate_dir/listed.txt" && [[ "$declared" != *",$dependency,"* ]]; then
        echo "$name requires shared extension $dependency, which the list does not declare." >&2
        return 1
      fi
    done < "$gate_dir/dependencies.txt"
    if [[ "$requires" != "-" ]]; then
      for dependency in ${requires//,/ }; do
        if ! grep -Fqx "$dependency" "$gate_dir/dependencies.txt"; then
          echo "$name does not require $dependency, but the list declares it." >&2
          return 1
        fi
      done
    fi

    if [[ "$state" == "off" ]]; then
      version="$("$PHP_BIN" -n -d "extension_dir=$modules_dir" "${flags[@]}" \
        -r 'echo phpversion($argv[1]);' -- "$name")"
      if [[ -z "$version" || "$version" =~ [Aa]lpha|[Bb]eta|RC|rc|[Dd]ev ]]; then
        echo "$name reports a prerelease or missing version: '${version}'. Pin a stable release." >&2
        return 1
      fi
      echo "Loaded $name $version"
    fi

    if [[ "$PLATFORM" == linux-* ]]; then
      verify_linux_elf "$so_file" "$name.so"
      elf_defined_symbols "$PHP_BIN" > "$gate_dir/provided.txt"
      verify_linux_symbols_resolve "$so_file" "$name.so" "$requires" "$gate_dir/provided.txt"
      continue
    fi

    install_name="$(otool -D "$so_file" | tail -n +2)"
    while IFS= read -r library; do
      if [[ -n "$library" && "$library" != "$install_name" \
        && "$library" != /usr/lib/* && "$library" != /System/Library/* ]]; then
        echo "$name.so links a non-system library: $library" >&2
        return 1
      fi
    done < <(otool -L "$so_file" | tail -n +2 | awk '{ print $1 }')

    minimum="$(vtool -show-build "$so_file" | awk '$1 == "minos" { print $2; exit }')"
    if [[ "$minimum" != "26.0" ]]; then
      echo "$name.so targets macOS ${minimum:-unknown}, expected 26.0." >&2
      return 1
    fi
  done <<< "$SHARED_ROWS"

  if grep -Eq '^#define HAVE_UNIX_H' "$BUILD_DIR/buildroot/include/php/main/php_config.h"; then
    echo "php_config.h still defines HAVE_UNIX_H; user-built extensions would fail." >&2
    return 1
  fi

  echo "Shared extension gate passed."
}

# The module gates below compare names, which say nothing about what was compiled
# into a module. Only s4 builds everything a release ships.
if [[ "$STAGE" == "s4" ]]; then
  # shellcheck disable=SC2086 # one extension name per word
  "$PHP_BIN" -n "$SCRIPT_DIR/verify-functions.php" "$BUILD_DIR/source/php-src" $UNBUILT
  # shellcheck disable=SC2086
  "$PHP_BIN" -n "$SCRIPT_DIR/verify-features.php" $UNBUILT
fi

if [[ -n "$SHARED_ROWS" ]]; then
  # package.sh reads $BUILD_DIR/shared-extensions.txt, the filtered list this
  # gate verifies, not the working tree's stage list.
  verify_shared_extensions "$MODULE_LIST"
elif [[ "$STAGE" == "s4" ]]; then
  "$SCRIPT_DIR/compare-modules.sh" "$PHP_BIN" "$MODULE_LIST" exact
else
  "$SCRIPT_DIR/compare-modules.sh" "$PHP_BIN" "$STAGE_FILE" subset
fi

echo "Stage $STAGE passed: $PHP_BIN"
