# Shared RXNU macOS 26.7.3 (Darwin 25) developer & Homebrew environment
export PATH="/usr/local/homebrew/bin:/usr/local/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin"
export LANG="${LANG:-en_US.UTF-8}"
export LC_ALL="${LC_ALL:-en_US.UTF-8}"
export TERM="${TERM:-xterm-256color}"
export HOME="${HOME:-/private/var/root}"

# Go 1.26.2 (caches in RAM /tmp for fast CoW-free builds)
export GOROOT="/usr/local"
export GOPATH="/tmp/gopath"
export GOCACHE="/tmp/gocache"
export GOTMPDIR="/tmp/gotmp"
export GOTELEMETRY="off"
export GODEBUG="asyncpreemptoff=1"
export CGO_ENABLED="0"

# Apple Clang 21 + MacOSX26.7.sdk
export SDKROOT="/usr/local/sdk/MacOSX26.7.sdk"
export CC="/usr/local/bin/clang"
export CXX="/usr/local/bin/clang++"

# Git 2.49.0 + Radare2 6.1.8 + OpenSSL 4 + file + CA Certificates
export GIT_EXEC_PATH="/usr/local/libexec/git-core"
export GIT_TEMPLATE_DIR="/usr/local/share/git-core/templates"
export R2_PREFIX="/usr/local"
export OPENSSL_MODULES="/usr/local/lib/ossl-modules"
export MAGIC="/usr/local/share/file/magic.mgc"
if [ -f /usr/local/etc/ca-certificates/cert.pem ]; then
    export SSL_CERT_FILE="/usr/local/etc/ca-certificates/cert.pem"
    export CURL_CA_BUNDLE="/usr/local/etc/ca-certificates/cert.pem"
    export GIT_SSL_CAINFO="/usr/local/etc/ca-certificates/cert.pem"
fi

# Homebrew 7.0.21 (lazy zero-preload APFS root /usr/local/homebrew + fast RAM/overlay writes)
if [ -d /usr/local/homebrew/Homebrew ]; then
    export HOMEBREW_PREFIX="/usr/local/homebrew"
    export HOMEBREW_CELLAR="/usr/local/homebrew/Cellar"
    export HOMEBREW_REPOSITORY="/usr/local/homebrew/Homebrew"
    export HOMEBREW_CACHE="/usr/local/homebrew/cache"
    export HOMEBREW_TEMP="/tmp"
    export HOMEBREW_CURL_PATH="/usr/bin/curl"
    export HOMEBREW_GIT_PATH="/usr/local/bin/git"
    export HOMEBREW_NO_AUTO_UPDATE="1"
    export HOMEBREW_NO_ANALYTICS="1"
    export HOMEBREW_NO_ENV_HINTS="1"
    export HOMEBREW_NO_INSTALL_CLEANUP="1"
    export HOMEBREW_FORCE_VENDOR_RUBY="1"
    export HOMEBREW_ALLOW_ROOT="1"
fi
