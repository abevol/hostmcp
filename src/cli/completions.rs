pub fn generate(shell: &str) -> Result<&'static str, String> {
    match shell.trim().to_ascii_lowercase().as_str() {
        "bash" => Ok(BASH_COMPLETION),
        "zsh" => Ok(ZSH_COMPLETION),
        "fish" => Ok(FISH_COMPLETION),
        "powershell" | "pwsh" => Ok(PS_COMPLETION),
        other => Err(format!(
            "Unsupported shell \"{other}\".\nCause: completions only supports bash, zsh, fish, or powershell.\nNext: run `hostmcp completions powershell` (or bash/zsh/fish)."
        )),
    }
}

const BASH_COMPLETION: &str = r#"_hostmcp() {
  local cur prev opts cmds
  COMPREPLY=()
  cur="${COMP_WORDS[COMP_CWORD]}"
  prev="${COMP_WORDS[COMP_CWORD-1]}"
  cmds="start stdio status url stop ps doctor connect logs audit reload restart rotate-key completions ui service"
  opts="-r --root -p --port -d --daemon -f --foreground --profile --read-only --read-write --full-control --tunnel --cf-token --cf-hostname --cf-relogin --local-only --resume --lang --json --help --version"
  if [[ ${COMP_CWORD} -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "${cmds} ${opts}" -- "${cur}") )
    return 0
  fi
  case "${COMP_WORDS[1]}" in
    connect)
      COMPREPLY=( $(compgen -W "claude-desktop claude-code cursor codex vscode windsurf antigravity gemini-cli print --apply --dry-run --stdio --name --profile --json" -- "${cur}") )
      ;;
    completions)
      COMPREPLY=( $(compgen -W "bash zsh fish powershell" -- "${cur}") )
      ;;
    service)
      COMPREPLY=( $(compgen -W "install uninstall --profile" -- "${cur}") )
      ;;
    *)
      if [[ "${prev}" == "--tunnel" ]]; then
        COMPREPLY=( $(compgen -W "auto local tunnl_gg localhost_run cloudflare_quick cloudflare_auth frp_custom tailscale_funnel" -- "${cur}") )
      else
        COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
      fi
      ;;
  esac
}
complete -F _hostmcp hostmcp
"#;

const ZSH_COMPLETION: &str = r#"#compdef hostmcp
_hostmcp() {
  local -a cmds
  cmds=(
    'start:Start HostMCP HTTP/tunnel server'
    'stdio:Run MCP over stdio'
    'status:Show running instance status'
    'url:Print active MCP URL'
    'stop:Stop running instance'
    'ps:List running HostMCP instances'
    'doctor:Check environment and dependencies'
    'connect:Configure an MCP client'
    'logs:Tail daemon logs'
    'audit:Tail audit events'
    'reload:Hot-reload running config'
    'restart:Restart running instance'
    'rotate-key:Rotate secret key'
    'completions:Generate shell completions'
    'ui:Open local loopback dashboard'
    'service:Manage startup service'
  )
  _arguments '1:command:->cmd' '*::args:->args'
  case $state in
    cmd) _describe 'command' cmds ;;
    args)
      case $words[2] in
        connect) _values 'target' claude-desktop claude-code cursor codex vscode windsurf antigravity gemini-cli print ;;
        completions) _values 'shell' bash zsh fish powershell ;;
        service) _values 'action' install uninstall ;;
      esac
      ;;
  esac
}
_hostmcp "$@"
"#;

const FISH_COMPLETION: &str = r#"complete -c hostmcp -f
for cmd in start stdio status url stop ps doctor connect logs audit reload restart rotate-key completions ui service
  complete -c hostmcp -n "__fish_use_subcommand" -a "$cmd"
end
complete -c hostmcp -l root -s r -d "Allowed root path"
complete -c hostmcp -l port -s p -d "Listen port"
complete -c hostmcp -l daemon -s d -d "Run in background"
complete -c hostmcp -l foreground -s f -d "Run in foreground"
complete -c hostmcp -l profile -d "Instance profile"
complete -c hostmcp -l read-only -d "Read-only mode"
complete -c hostmcp -l read-write -d "Read-write mode"
complete -c hostmcp -l full-control -d "Full control mode"
complete -c hostmcp -l cf-token -d "Cloudflare tunnel token"
complete -c hostmcp -l cf-hostname -d "Cloudflare hostname or subdomain"
complete -c hostmcp -l cf-relogin -d "Re-login Cloudflare CLI and switch domain"
complete -c hostmcp -l json -d "JSON output"
complete -c hostmcp -l lang -d "Language"
complete -c hostmcp -n "__fish_seen_subcommand_from connect" -a "claude-desktop claude-code cursor codex vscode windsurf antigravity gemini-cli print"
complete -c hostmcp -n "__fish_seen_subcommand_from completions" -a "bash zsh fish powershell"
complete -c hostmcp -n "__fish_seen_subcommand_from service" -a "install uninstall"
"#;

const PS_COMPLETION: &str = r#"Register-ArgumentCompleter -Native -CommandName hostmcp -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $tokens = $commandAst.CommandElements
  $sub = if ($tokens.Count -ge 2) { $tokens[1].ToString() } else { '' }
  $items = switch ($sub) {
    'connect' { @('claude-desktop','claude-code','cursor','codex','vscode','windsurf','antigravity','gemini-cli','print','--apply','--dry-run','--stdio','--name','--profile','--json') }
    'completions' { @('bash','zsh','fish','powershell') }
    'service' { @('install','uninstall','--profile') }
    default { @('start','stdio','status','url','stop','ps','doctor','connect','logs','audit','reload','restart','rotate-key','completions','ui','service','-r','--root','-p','--port','-d','--daemon','-f','--foreground','--profile','--read-only','--read-write','--full-control','--tunnel','--cf-token','--cf-hostname','--cf-relogin','--local-only','--resume','--lang','--json') }
  }
  $items | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
    [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
  }
}
"#;

#[cfg(test)]
mod tests {
    use super::generate;

    #[test]
    fn generates_all_four_shells_and_rejects_unknown() {
        assert!(generate("bash").unwrap().contains("_hostmcp"));
        assert!(generate("zsh").unwrap().contains("#compdef hostmcp"));
        assert!(generate("fish").unwrap().contains("complete -c hostmcp"));
        assert!(generate("powershell").unwrap().contains("Register-ArgumentCompleter"));
        assert!(generate("tcsh").is_err());
    }
}
