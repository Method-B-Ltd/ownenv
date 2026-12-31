"""Generate bash completion from `ownenv.cli.build_parser()`.

The declarative command/flag/completer tables are derived directly from the
argparse parser so subcommands, options, value-taking flags, and static choices
cannot drift from the CLI. Only domain-specific value completer kinds live in
`COMPLETERS`, and `extract_spec()` rejects both unmapped value arguments and
stale entries.
"""

from __future__ import annotations

import argparse
import shlex
from dataclasses import dataclass

from . import cli, image

# Domain-specific value completer kinds (for arguments without static `choices`).
VALID_KINDS = frozenset({
    "none",
    "dir",
    "project",
    "running_project",
    "project_or_build",
    "template",
    "template_or_project",
    "module_delta",
    "module_delta_csv",
    "denied_host",
    "allowed_host",
})

# Explicit completer kinds for value-taking options and positionals that
# argparse cannot infer on its own. Keys are `(subcommand, option_or_dest)`,
# using the longest option string for flags (e.g. `"--path"`) and space-joined
# names for nested subcommands (e.g. `"host allow"`).
COMPLETERS: dict[tuple[str, str], str] = {
    ("init", "name"): "none",
    ("init", "--path"): "dir",
    ("init", "--template"): "template",
    ("init", "--module"): "module_delta",
    ("fetch", "template"): "template",
    ("build", "target"): "template_or_project",
    ("build", "--modules"): "module_delta_csv",
    ("shell", "project"): "running_project",
    ("down", "project"): "running_project",
    ("reload", "project"): "running_project",
    ("rm", "project"): "project_or_build",
    ("host allow", "host"): "denied_host",
    ("host deny", "host"): "allowed_host",
    ("host mute", "host"): "denied_host",
}

# Convention defaults for positional dest names not overridden in COMPLETERS.
DEFAULT_POSITIONAL_KINDS: dict[str, str] = {
    "project": "project",
}


@dataclass(frozen=True)
class CommandSpec:
    name: str
    options: tuple[str, ...]
    option_kinds: dict[str, str]
    positional_kinds: tuple[str, ...]
    takes_command: bool
    subcommands: tuple[CommandSpec, ...] = ()

    @property
    def bash_key(self) -> str:
        return self.name.replace(" ", ":")


def _resolve_kind(
    cmd: str,
    key: str,
    action: argparse.Action,
    seen: set[tuple[str, str]],
    *,
    is_positional: bool,
) -> str:
    if action.choices is not None:
        return "choices:" + " ".join(str(c) for c in action.choices)
    pair = (cmd, key)
    if pair in COMPLETERS:
        seen.add(pair)
        kind = COMPLETERS[pair]
    elif is_positional and key in DEFAULT_POSITIONAL_KINDS:
        kind = DEFAULT_POSITIONAL_KINDS[key]
    else:
        raise ValueError(
            f"ownenv {cmd} {key}: no completer registered in ownenv.completion.COMPLETERS"
        )
    if kind not in VALID_KINDS:
        raise ValueError(f"ownenv {cmd} {key}: unknown completer kind {kind!r}")
    return kind


def _extract_command(
    name: str,
    sub: argparse.ArgumentParser,
    seen: set[tuple[str, str]],
) -> CommandSpec:
    options: list[str] = []
    option_kinds: dict[str, str] = {}
    positional_kinds: list[str] = []
    subcommands: list[CommandSpec] = []
    takes_command = False

    for action in sub._actions:
        if isinstance(action, argparse._HelpAction):
            continue
        if isinstance(action, argparse._SubParsersAction):
            for child_name, child_parser in sorted(action.choices.items()):
                subcommands.append(
                    _extract_command(f"{name} {child_name}", child_parser, seen)
                )
            continue
        if action.option_strings:
            options.extend(action.option_strings)
            if action.nargs != 0:
                canonical = max(action.option_strings, key=len)
                kind = _resolve_kind(name, canonical, action, seen, is_positional=False)
                for opt in action.option_strings:
                    option_kinds[opt] = kind
        elif action.dest == "command":
            takes_command = True
        else:
            kind = _resolve_kind(name, action.dest, action, seen, is_positional=True)
            positional_kinds.append(kind)

    return CommandSpec(
        name=name,
        options=tuple(options),
        option_kinds=option_kinds,
        positional_kinds=tuple(positional_kinds),
        takes_command=takes_command,
        subcommands=tuple(subcommands),
    )


def extract_spec(parser: argparse.ArgumentParser | None = None) -> list[CommandSpec]:
    """Extract completion metadata from `build_parser()` and validate `COMPLETERS`."""
    parser = parser or cli.build_parser()
    subparsers_action = next(
        a for a in parser._actions if isinstance(a, argparse._SubParsersAction)
    )
    internal = set(cli.INTERNAL_VERBS)
    seen: set[tuple[str, str]] = set()
    specs = [
        _extract_command(name, sub, seen)
        for name, sub in sorted(subparsers_action.choices.items())
        if name not in internal
    ]

    if stale := sorted(set(COMPLETERS) - seen):
        formatted = ", ".join(f"{c} {k}" for c, k in stale)
        raise ValueError(f"stale COMPLETERS entries not found in cli.build_parser(): {formatted}")

    return specs


def _iter_all_specs(specs: list[CommandSpec]) -> list[CommandSpec]:
    out: list[CommandSpec] = []
    for s in specs:
        out.append(s)
        out.extend(s.subcommands)
    return out


def _render_tables(specs: list[CommandSpec]) -> str:
    commands = " ".join(s.name for s in specs)
    all_specs = _iter_all_specs(specs)

    subcmd_lines = [
        f"        {s.bash_key}) printf '%s\\n' "
        f"{' '.join(shlex.quote(c.name.split()[-1]) for c in s.subcommands)} ;;"
        for s in specs
        if s.subcommands
    ]
    opt_lines = [
        f"        {s.bash_key}) printf '%s\\n' {' '.join(shlex.quote(o) for o in s.options)} ;;"
        for s in all_specs
        if s.options
    ]
    opt_kind_lines = [
        f"        {s.bash_key}:{opt}) printf '%s\\n' {shlex.quote(kind)} ;;"
        for s in all_specs
        for opt, kind in sorted(s.option_kinds.items())
    ]
    pos_kind_lines = [
        f"        {s.bash_key}:{idx}) printf '%s\\n' {shlex.quote(kind)} ;;"
        for s in all_specs
        for idx, kind in enumerate(s.positional_kinds)
    ]
    cmd_passthrough = "|".join(s.bash_key for s in all_specs if s.takes_command)

    lines = [
        f"_ownenv_commands={shlex.quote(commands)}",
        "",
        "_ownenv_subcommands() {",
        '    case "$1" in',
        *subcmd_lines,
        "    esac",
        "}",
        "",
        "_ownenv_cmd_opts() {",
        '    case "$1" in',
        *opt_lines,
        "    esac",
        "}",
        "",
        "_ownenv_opt_kind() {",
        '    case "$1:$2" in',
        *opt_kind_lines,
        "    esac",
        "}",
        "",
        "_ownenv_pos_kind() {",
        '    case "$1:$2" in',
        *pos_kind_lines,
        "    esac",
        "}",
        "",
        "_ownenv_takes_command() {",
        '    case "$1" in',
        *(
            [f"        {cmd_passthrough}) return 0 ;;"]
            if cmd_passthrough else []
        ),
        "        *) return 1 ;;",
        "    esac",
        "}",
    ]
    return "\n".join(lines)


_BASH_TEMPLATE = """\
# Bash completion for ownenv (generated from ownenv.cli).

{tables}

_ownenv_share_dir() {{
    local default_share={share_dir_quoted}
    printf '%s\\n' "${{OWNENV_SHARE:-$default_share}}"
}}

_ownenv_projects() {{
    local dir="${{XDG_CONFIG_HOME:-$HOME/.config}}/ownenv/projects"
    local f
    for f in "$dir"/*.toml; do
        [[ -f "$f" ]] || continue
        f="${{f##*/}}"
        printf '%s\\n' "${{f%.toml}}"
    done
}}

_ownenv_running_projects() {{
    local unit name found=0
    if command -v systemctl >/dev/null 2>&1; then
        while read -r unit _; do
            [[ "$unit" == ownenv@*.service ]] || continue
            name="${{unit#ownenv@}}"
            name="${{name%.service}}"
            [[ -n "$name" ]] || continue
            printf '%s\\n' "$name"
            found=1
        done < <(systemctl --user list-units --state=active --plain --no-legend 'ownenv@*.service' 2>/dev/null)
    fi
    if (( ! found )); then
        _ownenv_projects
    fi
}}

_ownenv_project_or_build() {{
    _ownenv_projects
    local state="${{XDG_DATA_HOME:-$HOME/.local/share}}/ownenv/ch/state/{build_instance}"
    if [[ -d "$state" ]]; then
        printf '%s\\n' {build_instance_quoted}
    fi
}}

_ownenv_templates() {{
    local cfg="${{XDG_CONFIG_HOME:-$HOME/.config}}/ownenv/templates"
    local share
    share="$(_ownenv_share_dir)/templates"
    local -A seen=()
    local base d name
    for base in "$cfg" "$share"; do
        [[ -d "$base" ]] || continue
        for d in "$base"/*/; do
            [[ -f "${{d}}provision.sh" ]] || continue
            name="${{d%/}}"
            name="${{name##*/}}"
            if [[ -z "${{seen[$name]+x}}" ]]; then
                seen["$name"]=1
                printf '%s\\n' "$name"
            fi
        done
    done
}}

_ownenv_template_or_project() {{
    local -A seen=()
    local item
    while IFS= read -r item; do
        [[ -n "$item" && -z "${{seen[$item]+x}}" ]] || continue
        seen["$item"]=1
        printf '%s\\n' "$item"
    done < <(_ownenv_templates; _ownenv_projects)
}}

_ownenv_modules() {{
    local cfg="${{XDG_CONFIG_HOME:-$HOME/.config}}/ownenv/modules"
    local share
    share="$(_ownenv_share_dir)/modules"
    local -A seen=()
    local base d name
    for base in "$cfg" /etc/ownenv/modules "$share"; do
        [[ -d "$base" ]] || continue
        for d in "$base"/*/; do
            [[ -f "${{d}}module.toml" ]] || continue
            name="${{d%/}}"
            name="${{name##*/}}"
            if [[ -z "${{seen[$name]+x}}" ]]; then
                seen["$name"]=1
                printf '%s\\n' "$name"
            fi
        done
    done
}}

_ownenv_denied_hosts() {{
    local dir="${{XDG_STATE_HOME:-$HOME/.local/state}}/ownenv/log"
    local -A seen=()
    local f _ts verdict host _rest
    for f in "$dir"/*.log.1 "$dir"/*.log; do
        [[ -f "$f" ]] || continue
        case "$f" in *.listener.log|*.listener.log.1) continue ;; esac
        while read -r _ts verdict host _rest; do
            [[ "$verdict" == "DENY" && -n "$host" && "$host" != "-" ]] || continue
            if [[ -z "${{seen[$host]+x}}" ]]; then
                seen["$host"]=1
                printf '%s\\n' "$host"
            fi
        done < "$f"
    done
}}

_ownenv_allowed_hosts() {{
    local cfg="${{XDG_CONFIG_HOME:-$HOME/.config}}/ownenv"
    local -A seen=()
    local f line host
    for f in "$cfg/egress-allow.list" "$cfg/projects"/*.allow.list; do
        [[ -f "$f" ]] || continue
        while IFS= read -r line; do
            line="${{line%%#*}}"
            read -r host _ <<< "$line"
            host="${{host,,}}"
            [[ -n "$host" ]] || continue
            if [[ -z "${{seen[$host]+x}}" ]]; then
                seen["$host"]=1
                printf '%s\\n' "$host"
            fi
        done < "$f"
    done
}}

_ownenv_complete_module_delta() {{
    local cur="$1" prefix="$2"
    local sign="" stem="$cur"
    if [[ "$cur" == +* || "$cur" == -* ]]; then
        sign="${{cur:0:1}}"
        stem="${{cur:1}}"
    fi
    local m
    while IFS= read -r m; do
        [[ "$m" == "$stem"* ]] && COMPREPLY+=("${{prefix}}${{sign}}${{m}}")
    done < <(_ownenv_modules)
}}

_ownenv_complete_module_delta_csv() {{
    local cur="$1" opt_prefix="$2"
    local csv_prefix="" token="$cur"
    local -A used=()
    if [[ "$cur" == *,* ]]; then
        csv_prefix="${{cur%,*}},"
        token="${{cur##*,}}"
        local -a parts=()
        IFS=, read -ra parts <<< "${{cur%,*}}"
        local item bare
        for item in "${{parts[@]}}"; do
            bare="${{item#[+-]}}"
            [[ -n "$bare" ]] && used["$bare"]=1
        done
    fi
    local sign="" stem="$token"
    if [[ "$token" == +* || "$token" == -* ]]; then
        sign="${{token:0:1}}"
        stem="${{token:1}}"
    fi
    local m
    while IFS= read -r m; do
        [[ -n "${{used[$m]+x}}" ]] && continue
        [[ "$m" == "$stem"* ]] && COMPREPLY+=("${{opt_prefix}}${{csv_prefix}}${{sign}}${{m}}")
    done < <(_ownenv_modules)
}}

_ownenv_complete_kind() {{
    local kind="$1" cur="$2" prefix="$3"
    local item
    case "$kind" in
        none|"")
            return 0
            ;;
        dir)
            local -a dirs=()
            mapfile -t dirs < <(compgen -d -- "$cur")
            for item in "${{dirs[@]}}"; do
                COMPREPLY+=("${{prefix}}${{item}}")
            done
            if [[ -z "$prefix" ]]; then
                compopt -o filenames 2>/dev/null || true
            fi
            ;;
        choices:*)
            local vals="${{kind#choices:}}"
            while IFS= read -r item; do
                COMPREPLY+=("${{prefix}}${{item}}")
            done < <(compgen -W "$vals" -- "$cur")
            ;;
        project)
            while IFS= read -r item; do
                [[ "$item" == "$cur"* ]] && COMPREPLY+=("${{prefix}}${{item}}")
            done < <(_ownenv_projects)
            ;;
        running_project)
            while IFS= read -r item; do
                [[ "$item" == "$cur"* ]] && COMPREPLY+=("${{prefix}}${{item}}")
            done < <(_ownenv_running_projects)
            ;;
        project_or_build)
            while IFS= read -r item; do
                [[ "$item" == "$cur"* ]] && COMPREPLY+=("${{prefix}}${{item}}")
            done < <(_ownenv_project_or_build)
            ;;
        template)
            while IFS= read -r item; do
                [[ "$item" == "$cur"* ]] && COMPREPLY+=("${{prefix}}${{item}}")
            done < <(_ownenv_templates)
            ;;
        template_or_project)
            while IFS= read -r item; do
                [[ "$item" == "$cur"* ]] && COMPREPLY+=("${{prefix}}${{item}}")
            done < <(_ownenv_template_or_project)
            ;;
        module_delta)
            _ownenv_complete_module_delta "$cur" "$prefix"
            ;;
        module_delta_csv)
            _ownenv_complete_module_delta_csv "$cur" "$prefix"
            ;;
        denied_host)
            while IFS= read -r item; do
                [[ "$item" == "$cur"* ]] && COMPREPLY+=("${{prefix}}${{item}}")
            done < <(_ownenv_denied_hosts)
            ;;
        allowed_host)
            while IFS= read -r item; do
                [[ "$item" == "$cur"* ]] && COMPREPLY+=("${{prefix}}${{item}}")
            done < <(_ownenv_allowed_hosts)
            ;;
    esac
}}

_ownenv() {{
    COMPREPLY=()
    local cur="${{COMP_WORDS[COMP_CWORD]}}"
    local prev=""
    (( COMP_CWORD > 0 )) && prev="${{COMP_WORDS[COMP_CWORD-1]}}"

    if (( COMP_CWORD == 1 )); then
        mapfile -t COMPREPLY < <(compgen -W "$_ownenv_commands" -- "$cur")
        return 0
    fi

    local cmd="${{COMP_WORDS[1]}}"
    local start_idx=2
    local subs
    subs="$(_ownenv_subcommands "$cmd")"
    if [[ -n "$subs" ]]; then
        if (( COMP_CWORD == 2 )); then
            mapfile -t COMPREPLY < <(compgen -W "$subs" -- "$cur")
            return 0
        fi
        cmd="${{cmd}}:${{COMP_WORDS[2]}}"
        start_idx=3
    fi

    local pos_idx=0 has_all=0 has_global=0
    local i="$start_idx" w kind
    while (( i < COMP_CWORD )); do
        w="${{COMP_WORDS[i]}}"
        if [[ "$w" == "--" ]]; then
            if _ownenv_takes_command "$cmd"; then
                return 0
            fi
            (( i++ ))
            continue
        fi
        if [[ "$w" == --*=* ]]; then
            (( i++ ))
            continue
        fi
        kind="$(_ownenv_opt_kind "$cmd" "$w")"
        if [[ -n "$kind" ]]; then
            if (( i + 1 < COMP_CWORD )) && [[ "${{COMP_WORDS[i+1]}}" == "=" ]]; then
                (( i += 3 ))
            else
                (( i += 2 ))
            fi
            continue
        fi
        if [[ "$w" == -* ]]; then
            [[ "$cmd" == "reload" && "$w" == "--all" ]] && has_all=1
            [[ "$cmd" == host:* && ( "$w" == "--global" || "$w" == "-g" ) ]] && has_global=1
            (( i++ ))
            continue
        fi
        (( pos_idx++ ))
        (( i++ ))
    done

    # Option value completion:
    #   1) `--opt=val` as one word (when `=` is not in COMP_WORDBREAKS)
    #   2) `--opt = val` split by bash's default COMP_WORDBREAKS
    #   3) `--opt =` right after typing `=`
    #   4) `--opt val`
    if [[ "$cur" == --*=* ]]; then
        local opt="${{cur%%=*}}" val="${{cur#*=}}"
        kind="$(_ownenv_opt_kind "$cmd" "$opt")"
        if [[ -n "$kind" ]]; then
            _ownenv_complete_kind "$kind" "$val" "${{opt}}="
        fi
        return 0
    fi

    if [[ "$prev" == "=" ]] && (( COMP_CWORD >= 3 )); then
        kind="$(_ownenv_opt_kind "$cmd" "${{COMP_WORDS[COMP_CWORD-2]}}")"
        if [[ -n "$kind" ]]; then
            _ownenv_complete_kind "$kind" "$cur" ""
            return 0
        fi
    fi

    if [[ "$cur" == "=" ]]; then
        kind="$(_ownenv_opt_kind "$cmd" "$prev")"
        if [[ -n "$kind" ]]; then
            _ownenv_complete_kind "$kind" "" ""
            return 0
        fi
    fi

    kind="$(_ownenv_opt_kind "$cmd" "$prev")"
    if [[ -n "$kind" ]]; then
        _ownenv_complete_kind "$kind" "$cur" ""
        return 0
    fi

    if [[ "$cur" == -* ]]; then
        mapfile -t COMPREPLY < <(compgen -W "$(_ownenv_cmd_opts "$cmd")" -- "$cur")
        return 0
    fi

    if (( has_all )); then
        return 0
    fi

    kind="$(_ownenv_pos_kind "$cmd" "$pos_idx")"
    if (( has_global )) && [[ "$kind" == "project" ]]; then
        return 0
    fi
    if [[ -n "$kind" ]]; then
        _ownenv_complete_kind "$kind" "$cur" ""
    fi
}}

complete -F _ownenv ownenv
"""


def render_bash(share_dir: str = "/usr/share/ownenv") -> str:
    """Render the complete bash completion script from `ownenv.cli.build_parser()`."""
    specs = extract_spec()
    return _BASH_TEMPLATE.format(
        tables=_render_tables(specs),
        share_dir_quoted=shlex.quote(share_dir),
        build_instance=image.BUILD_INSTANCE,
        build_instance_quoted=shlex.quote(image.BUILD_INSTANCE),
    )
