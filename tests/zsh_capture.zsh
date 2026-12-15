# SPDX-License-Identifier: GPL-3.0-or-later
# Print the candidates zsh's completion offers at the end of a command line.
#
#   zsh -f tests/zsh_capture.zsh <completion directory> <command line>
#
# It drives an interactive zsh in a pseudo-terminal, presses Tab, and records
# what the completion functions add (one "candidate | description" per line).
# The child zsh sources this file again with --setup.

if [[ $1 == --setup ]]; then
    PROMPT=
    COLUMNS=500
    autoload -U compinit && compinit -u -d $CAPTURE_OUT.zcompdump
    zstyle ':completion:*' insert-tab false
    compadd() {
        if [[ ${@[1,(i)(-|--)]} == *-(O|A|D)\ * ]]; then
            builtin compadd "$@"
            return
        fi
        local -a hits descriptions
        local given
        if (( $@[(I)-d] )); then
            given=${@[$[${@[(i)-d]}+1]]}
            if [[ $given == \(* ]]; then
                eval "descriptions=$given"
            else
                descriptions=("${(@P)given}")
            fi
        fi
        builtin compadd -A hits -D descriptions "$@"
        local i text
        for i in {1..$#hits}; do
            text=${${descriptions[i]#${hits[i]}}##[[:space:]-]#}
            print -r -- "${hits[i]}${text:+ | $text}" >> $CAPTURE_OUT
        done
    }
    _capture_done() { print -r -- "<DONE>" >> $CAPTURE_OUT; exit }
    comppostfuncs=(_capture_done)
    bindkey '^M' undefined-key
    bindkey '^J' undefined-key
    bindkey '^I' complete-word
    return
fi

zmodload zsh/zpty || exit 2
local self=${(%):-%x} directory=$1 line=$2 chunk
export CAPTURE_OUT=${TMPDIR:-/tmp}/zsh-capture.$$
rm -f $CAPTURE_OUT
zpty capture ${ZSH_CAPTURE_SHELL:-zsh} -f -i
zpty -w capture "fpath=($directory \$fpath); source $self --setup"
zpty -w -n capture "$line"$'\t'
repeat 300; do
    [[ -f $CAPTURE_OUT ]] && grep -qx '<DONE>' $CAPTURE_OUT && break
    zpty -r -t capture chunk
    sleep 0.1
done
zpty -d capture
[[ -f $CAPTURE_OUT ]] && grep -vx '<DONE>' $CAPTURE_OUT | sort -u
rm -f $CAPTURE_OUT $CAPTURE_OUT.zcompdump
