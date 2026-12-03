{
  description = "Filter proxy that gives a jailed coding agent restricted access to one or more Gitea servers";

  inputs.nixpkgs.url = "github:nixos/nixpkgs?ref=nixos-unstable";

  outputs = {
    self,
    nixpkgs,
  }: let
    lib = nixpkgs.lib;
    systems = ["x86_64-linux" "aarch64-linux" "x86_64-darwin" "aarch64-darwin"];
    forAllSystems = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

    # Unconfigured proxy: `gitea-proxy --config config.json`.
    proxyFor = pkgs:
      pkgs.writeShellScriptBin "gitea-proxy" ''
        exec ${pkgs.python3}/bin/python3 ${./gitea_proxy.py} "$@"
      '';

    /*
    Configured proxy plus the client files for the jail.

    upstreams: attrset name -> {
      url        "https://gitea.example.org:3000" (no sub-path)
      port       local port of this upstream's listener, unique
      repos      [ "owner/repo" ... ]; everything else is denied
      tokenFile  real token, read when the proxy starts; never put it in the
                 store. Default: ~/.config/gitea-proxy/<name>.token
      pushPrefix branches the agent may push to. Default "claude/"
      user       tea login user (optional)
      default    tea default login (optional, else the first by name)
      gitUrls    remote URL prefixes that git should route through this
                 listener, e.g. [ "ssh://gitea@host:3022/" ]. url is always
                 included.
    }
    */
    mkGiteaProxy = pkgs: {
      upstreams,
      listen ? "127.0.0.1",
    }: let
      names = lib.attrNames upstreams;
      withDefaults =
        lib.mapAttrsToList (name: u: {
          inherit name;
          inherit (u) url port repos;
          tokenFile = u.tokenFile or "~/.config/gitea-proxy/${name}.token";
          pushPrefix = u.pushPrefix or "claude/";
          user = u.user or null;
          isDefault = u.default or (name == lib.head names);
          gitUrls = [(lib.removeSuffix "/" u.url + "/")] ++ (u.gitUrls or []);
        })
        upstreams;
      localUrl = u: "http://${listen}:${toString u.port}";

      config = pkgs.writeText "gitea-proxy.json" (builtins.toJSON {
        inherit listen;
        upstreams =
          map (u: {
            inherit (u) name url port repos tokenFile pushPrefix;
          })
          withDefaults;
      });

      # JSON is valid YAML, so tea reads this directly.
      teaConfig = pkgs.writeText "tea-config.yml" (builtins.toJSON {
        logins =
          map (u:
            {
              inherit (u) name;
              url = localUrl u;
              token = "via-proxy";
              default = u.isDefault;
            }
            // lib.optionalAttrs (u.user != null) {inherit (u) user;})
          withDefaults;
      });

      gitConfig = pkgs.writeText "gitea-proxy.gitconfig" (lib.concatMapStrings (u: ''
          [url "${localUrl u}/"]
          ${lib.concatMapStrings (g: "\tinsteadOf = ${g}\n") u.gitUrls}'')
        withDefaults);
    in {
      inherit config teaConfig gitConfig;
      package = pkgs.writeShellScriptBin "gitea-proxy" ''
        exec ${proxyFor pkgs}/bin/gitea-proxy --config ${config} "$@"
      '';
      # For github:andersonjoseph/jailed-agents: pass
      # `jailed-agents.lib.<system>.internals.jail.combinators`.
      jailOptions = combinators:
        with combinators; [
          (defer (ro-bind "${teaConfig}" (noescape "\"$HOME\"/.config/tea/config.yml")))
        ];
    };
  in {
    packages = forAllSystems (pkgs: {default = proxyFor pkgs;});

    lib = forAllSystems (pkgs: {mkGiteaProxy = mkGiteaProxy pkgs;});

    checks = forAllSystems (pkgs: {
      tests = pkgs.runCommand "gitea-proxy-tests" {} ''
        cp -r ${./.}/. src && chmod -R u+w src && cd src
        ${pkgs.python3}/bin/python3 -m unittest discover -s tests
        touch $out
      '';
    });
  };
}
