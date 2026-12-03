# gitea-proxy

Filter proxy that gives a jailed coding agent restricted access to one or more
Gitea servers. It runs outside the jail and holds the real tokens. Inside the
jail, `tea`, `git` and `curl` only know `http://127.0.0.1:<port>` and a dummy
token.

Per upstream, for its listed repos only:

- **Allowed:** reading the repo through the API (except hooks, deploy keys and
  Actions secrets/variables); issues, comments, labels, milestones and pull
  requests (create, edit, review); `git fetch` over HTTP; `git push` only to
  `refs/heads/<pushPrefix>*`.
- **Denied (403 `gitea-proxy: denied: …`):** everything else, in particular
  merging PRs, the contents/branches/tags API, repo settings, deleting issues
  and other repos.

## Use in a project flake

```nix
inputs.gitea-proxy.url = "https://github.com/couchpotato007/gitea-proxy";

# in outputs, with `jail = jailed-agents.lib.${system}.internals.jail;`
giteaProxy = gitea-proxy.lib.${system}.mkGiteaProxy {
  upstreams = {
    tnt = {
      url = "https://www.gitea.com";
      port = 3080;
      repos = [ "repo" ];
      user = "user";                                   # tea login user
      gitUrls = [ "ssh://gitea.url.com" ];
      # tokenFile = "~/.config/gitea-proxy/tnt.token";       # default
      # pushPrefix = "claude/";                              # default
    };
    other = {
      url = "https://git.example.org";
      port = 3081;
      repos = [ "me/foo" "me/bar" ];
    };
  };
};

myJailedClaudeCode = jailed-agents.lib.${system}.makeJailedClaudeCode {
  extraPkgs = [ pkgs.tea ];
  extraJailOptions = giteaProxy.jailOptions jail.combinators ++ [ … ];
};

devShells.${system}.default = pkgs.mkShell {
  packages = [ giteaProxy.package myJailedClaudeCode ];
};
```

Start `gitea-proxy` outside the jail, then the agent. `mkGiteaProxy` returns:

| Attribute     | What it is                                                                 |
| ------------- | -------------------------------------------------------------------------- |
| `package`     | `gitea-proxy` with the config baked in                                     |
| `config`      | the generated JSON config                                                  |
| `teaConfig`   | tea config with one login per upstream, pointing at the proxy              |
| `gitConfig`   | `url.<proxy>.insteadOf` rules for `url` and `gitUrls` of every upstream    |
| `jailOptions` | function of the jailed-agents combinators; binds `teaConfig` into the jail |

`jailOptions` does not bind `gitConfig`, so it can't shadow the agent's own git
config. Include it yourself, e.g. bind it to a path the jail's git config
`[include]`s.

Also keep the project's `flake.nix`, `flake.lock` and any policy files read-only
inside the jail, so the agent can't change the rules.

## Tokens

Each upstream reads `tokenFile` (default `~/.config/gitea-proxy/<name>.token`)
when the proxy starts. Tokens never go into the Nix store. Use a dedicated bot
user that is only a collaborator on the repos it needs, so the token is limited
on the server side too.

## Tests

```sh
nix flake check
# or
python3 -m unittest discover -s tests
```
