" Minimal defaults.vim for RXNU rebuilt BaseSystem_15.2 rootfs
if v:progname =~? "evim" || exists('skip_defaults_vim')
  finish
endif

if &compatible
  set nocompatible
endif

set backspace=indent,eol,start
set showmode
set ruler
set showcmd
set wildmenu
set autoindent
set incsearch
set history=200
set ttimeout
set ttimeoutlen=50
