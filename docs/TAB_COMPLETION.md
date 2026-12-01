Tab Completion
==============

`lswifi completion <shell>` prints a completion script for `bash`, `fish`, `powershell`, or `zsh`.

Bash
----

To enable bash tab completion for the current session:

```bash
source <(lswifi completion bash)
```

To make it permanent, add the script to your bash completion directory or source it from `~/.bashrc`:

```bash
echo 'source <(lswifi completion bash)' >> ~/.bashrc
```

Zsh
---

Either source the script from `~/.zshrc`:

```bash
source <(lswifi completion zsh)
```

Or install it as a completion file. zsh only loads files on `$fpath` whose names start with an underscore, so name it `_lswifi`:

```bash
mkdir -p ~/.zsh/completions
lswifi completion zsh > ~/.zsh/completions/_lswifi
```

In `~/.zshrc`, add that directory to `fpath` before `compinit` runs:

```bash
fpath=(~/.zsh/completions $fpath)
autoload -Uz compinit && compinit
```

Then start a new shell or run `exec zsh`.

Fish
----

Write the script to the completions directory:

```bash
lswifi completion fish > ~/.config/fish/completions/lswifi.fish
```

PowerShell
----------

To enable PowerShell tab completion for `lswifi`, run the following command in PowerShell:

```powershell
lswifi completion powershell | Out-String | Invoke-Expression
```

To make this permanent, add the above command to your PowerShell profile. To find and edit your profile:

```powershell
# View your profile location
$PROFILE

# Add the completion script to your profile
lswifi completion powershell | Out-String | Invoke-Expression >> $PROFILE

# Or edit manually
notepad $PROFILE
```

Then restart PowerShell or reload your profile:

```powershell
. $PROFILE
```
