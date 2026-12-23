# The fleet as a system-manager module: the gateway, the release it serves —
# api and the four guests it reaches, with the host side they all reach — and
# the gateway's configuration. Everything has a default for one host running
# this checkout, except what only its operator can know: the public names, and
# how consumers are authorized. See example.nix.
{ config, lib, pkgs, fleet, ... }:
let
  cfg = config.enclavid;
  inherit (lib) mkOption types;

  releases = lib.mapAttrsToList
    (name: r: r // { inherit name; built = fleet.release cfg.variant r.src; })
    cfg.releases;
  # The releases whose guests run on this host.
  local = lib.filter (r: r.guests) releases;
  gateways = lib.mapAttrsToList
    (name: g: g // { inherit name; built = fleet.release cfg.variant g.src; })
    cfg.gateways;
  gatewayHere = gateways != [ ];
  roles = [ "api" "storage" "compile-worker" "execution-worker" "hatch" ];

  # Where a release's guests are, from its index: context IDs as `fleet.cidOf`
  # gives them, host ports from their base + 100 × index. Index 0 has the
  # numbers a single release has always had.
  inherit (fleet) cidOf;
  portOf = r: base: toString (base + 100 * r.index);

  # The ports the guests listen on are on their measured command lines. Each is
  # written here once, in the relay that reaches it — api's two surfaces in
  # `apiPort`, which both ways of reaching them use — and the settings a
  # command line must carry are made from these and checked against the lines,
  # so a change to one that the other misses fails the build instead of
  # carrying nothing. The ports api's legs dial, and those of the hooks the
  # hatch asks, are not on a command line: they are handed to the guest at
  # launch, from these same relays.
  apiPort = { consumer = "8443"; applicant = "8444"; };
  # A vsock relay takes calls only from the guests meant to dial it: any other
  # guest on the host — one that has broken out of what it runs, say — reaches
  # nothing through it.
  onlyFrom = cids: lib.concatMap (cid: [ "--from" cid ]) cids;
  releaseRelays = r: let fromApi = onlyFrom [ (cidOf r "api") ]; in {
    storage = { listen = "vsock:${portOf r 8001}"; to = "vsock:${cidOf r "storage"}:8001"; flags = fromApi; };
    compile = { listen = "vsock:${portOf r 8002}"; to = "vsock:${cidOf r "compile-worker"}:8002"; flags = fromApi; };
    exec = { listen = "vsock:${portOf r 8003}"; to = "vsock:${cidOf r "execution-worker"}:8003"; flags = fromApi; };
    hatch = { listen = "vsock:${portOf r 8004}"; to = "vsock:${cidOf r "hatch"}:8004"; flags = fromApi; };
    health = { listen = "tcp:127.0.0.1:${portOf r 18445}"; to = "vsock:${cidOf r "api"}:8445"; };
  } // hookRelays r // lib.optionalAttrs (r.entrances != null) {
    # Where a gateway on another host reaches this release's api: over the
    # network, to a relay here, and on into the guest. Nothing is opened on the
    # way — the gateway's leg is RA-TLS to api itself.
    consumer-entrance = { listen = entrance r 19443; to = "vsock:${cidOf r "api"}:${apiPort.consumer}"; };
    applicant-entrance = { listen = entrance r 19444; to = "vsock:${cidOf r "api"}:${apiPort.applicant}"; };
  };
  entrance = r: base: "tcp:${r.entrances}:${portOf r base}";
  # The hooks a release's hatch asks — those `hatch` names, and no other —
  # each through a relay that takes calls from that hatch alone.
  hookRelays = r:
    let
      hook = base: to: {
        listen = "vsock:${portOf r base}";
        inherit to;
        flags = onlyFrom [ (cidOf r "hatch") ];
        unprivileged = true;
      };
    in
    lib.optionalAttrs (r.authorize != "none") { authorize-hook = hook 8005 r.authorize; }
    // lib.optionalAttrs (r.limits != null) { limits-hook = hook 8006 r.limits; };
  # How the gateways here reach a release's api: straight into its guest on
  # this host, or to its entrances wherever they are. One relay each, which
  # every gateway dials.
  gatewayToRelease = r: {
    consumer = {
      listen = "vsock:${portOf r 9443}";
      to = if r.entrances == null then "vsock:${cidOf r "api"}:${apiPort.consumer}" else entrance r 19443;
      flags = onlyFrom (map gatewayCid gateways);
    };
    applicant = {
      listen = "vsock:${portOf r 9444}";
      to = if r.entrances == null then "vsock:${cidOf r "api"}:${apiPort.applicant}" else entrance r 19444;
      flags = onlyFrom (map gatewayCid gateways);
    };
  };
  # Where a gateway is, from its index: the context ID 7 + 10 × index — a
  # release's guests take 3 to 6 of every ten — and host ports as a release's.
  # Its public listener is where it says: the one callers reach is the one
  # serving.
  gatewayCid = g: toString (g.index * 10 + 7);
  gatewayRelays = g: {
    public = {
      inherit (g) listen;
      to = "vsock:${gatewayCid g}:8446";
      flags = lib.optional cfg.public.proxyHeader "--proxy-protocol";
    };
    health = { listen = "tcp:127.0.0.1:${portOf g 18447}"; to = "vsock:${gatewayCid g}:8447"; };
    config = { listen = "tcp:${fleet.gatewayConfig g.index}"; to = "vsock:${gatewayCid g}:8448"; };
  };
  perRelease = relaysOf: rs: lib.listToAttrs (lib.concatMap
    (r: lib.mapAttrsToList (name: relay: lib.nameValuePair "${r.name}-${name}" relay) (relaysOf r))
    rs);
  perGateway = lib.listToAttrs (lib.concatMap
    (g: lib.mapAttrsToList (name: relay: lib.nameValuePair "gateway-${g.name}-${name}" relay) (gatewayRelays g))
    gateways);
  releaseSide = perRelease releaseRelays local
    // lib.optionalAttrs gatewayHere (perRelease gatewayToRelease releases);
  # The NTS servers every guest here keeps its clock by, from each one's own
  # list, and a pair of relays to each that all of them share: the key exchange
  # on the server's port, the time packets as datagrams on the next. The host
  # carries both blind — the key exchange ends inside the guest, against roots
  # in its measurement, and every time packet is authenticated with its keys.
  timeServers = lib.unique (lib.concatMap (x: fleet.timeServers x.src) (local ++ gateways));
  # Every guest here shares these relays, so none may hold more than a few of
  # their connections at once: a guest asks each server one packet at a time,
  # on a connection of its own, and has one key exchange with it at most. Any
  # guest may take them: they reach the servers named here and nothing else.
  timeRelayFlags = [ "--per-guest" "8" ];
  timeRelays = lib.listToAttrs (lib.concatMap
    (s: [
      (lib.nameValuePair "time-${s.port}" {
        listen = "vsock:${s.port}";
        to = "tcp:${s.name}:4460";
        flags = timeRelayFlags;
        unprivileged = true;
      })
      (lib.nameValuePair "time-${s.port}-packets" {
        listen = "vsock:${toString (lib.toInt s.port + 1)}";
        to = "udp:${s.name}:123";
        flags = timeRelayFlags;
        unprivileged = true;
      })
    ])
    timeServers);
  relays = releaseSide // perGateway // timeRelays;
  # A certificate run arms every gateway here, the one listening where callers
  # reach — `public.listen` — above all: the issuer's validator comes to it.
  configs = gs: lib.concatMapStringsSep "," (g: "http://${fleet.gatewayConfig g.index}") gs;
  reached = lib.filter (g: g.listen == cfg.public.listen) gateways;
  unreached = lib.filter (g: g.listen != cfg.public.listen) gateways;
  arming = lib.optionals (reached != [ ]) [ "--reached" (configs reached) ]
    ++ lib.optionals (unreached != [ ]) [ "--also" (configs unreached) ];

  # Where a hook answers, as host-relay names an address it dials.
  # On this host's loopback and nowhere else: a hook is asked in plain HTTP,
  # with a consumer's credential in the call.
  hookAddress = types.strMatching "tcp:127\\.0\\.0\\.1:[0-9]{1,5}";

  # The guest's own port a relay reaches: the last field of its `to`.
  into = relay: lib.last (lib.splitString ":" relay.to);
  carried = r: with releaseRelays r; {
    api = [
      "ENCLAVID_ADDRESS_IN_CONSUMER=${apiPort.consumer}"
      "ENCLAVID_ADDRESS_IN_APPLICANT=${apiPort.applicant}"
      "ENCLAVID_ADDRESS_IN_HEALTH=${into health}"
    ];
    storage = [ "ENCLAVID_STORAGE_LISTEN=${into storage}" ];
    compile-worker = [ "ENCLAVID_COMPILE_WORKER_LISTEN=${into compile}" ];
    execution-worker = [ "ENCLAVID_EXECUTION_WORKER_LISTEN=${into exec}" ];
    hatch = [ "ENCLAVID_HATCH_LISTEN=${into hatch}" ];
  };
  gatewayCarried = g:
    let relay = gatewayRelays g;
    in [
      "ENCLAVID_ADDRESS_IN_PUBLIC=${into relay.public}"
      "ENCLAVID_ADDRESS_IN_HEALTH=${into relay.health}"
      "ENCLAVID_ADDRESS_IN_CONFIG=${into relay.config}"
    ];

  # A role's launch settings as the one fw_cfg entry its guest reads them from
  # (crates/fleet-transport/src/launch.rs): `settings=key=value;…`. None set,
  # none sent, and the guest takes its own defaults.
  settingsEntry = r: role:
    let given = cfg.cvms.${role}.settings // lib.optionalAttrs (role == "hatch") (hookSettings r);
    in lib.optional (given != { }) ("settings=" + lib.concatStringsSep ";"
      (lib.mapAttrsToList (key: value: "${key}=${toString value}") given));

  # The hatch's settings the fleet gives it itself: the port each hook's relay
  # listens on. A hook it is given no port for, it does not ask.
  hookSettings = r: lib.mapAttrs'
    (name: relay: lib.nameValuePair "${name}-port" (lib.removePrefix "vsock:" relay.listen))
    (hookRelays r);

  # What a release's api legs dial: the port each peer's relay listens on, as
  # fw_cfg entries (crates/api/src/fleet/legs.rs) — so a relay and the dial
  # that reaches it are one definition.
  legPorts = r: with releaseRelays r; lib.concatStringsSep " " [
    "hatch-port=${lib.removePrefix "vsock:" hatch.listen}"
    "storage-port=${lib.removePrefix "vsock:" storage.listen}"
    "compile-worker-port=${lib.removePrefix "vsock:" compile.listen}"
    "execution-worker-port=${lib.removePrefix "vsock:" exec.listen}"
  ];

  # The gateway's table: a group per release, running that release's api and
  # reached under both names. A request that creates a session names a
  # release that is `nameable`, or is placed by the gateway among those that
  # are `placed` — a draining release is neither — and every other names the
  # group its link carries.
  open = lib.filter (r: !r.draining) releases;
  labels = rs: map (r: r.name) rs;
  named = [
    { path = "/"; groups = [{ match = "*"; }]; }
    { path = "/{*rest}"; groups = [{ match = "*"; }]; }
  ];
  # Only the halves set, so a host that sets none pushes the table it did.
  tuning = lib.filterAttrs (_: half: half != { }) cfg.cvms.gateway.tuning;
  table = lib.optionalAttrs (tuning != { }) { inherit tuning; } // {
    groups = lib.listToAttrs (map (r: lib.nameValuePair r.name { measurement = ""; }) releases);
    names = {
      ${cfg.names.verify} = lib.listToAttrs (map (r: lib.nameValuePair r.name [ "vsock://2:${portOf r 9444}" ]) releases);
      ${cfg.names.api} = lib.listToAttrs (map (r: lib.nameValuePair r.name [ "vsock://2:${portOf r 9443}" ]) releases);
    };
    routes = {
      ${cfg.names.api} = [{
        method = "POST";
        path = "/api/v1/sessions";
        groups =
          lib.optional (lib.any (r: r.nameable) open) { match = labels (lib.filter (r: r.nameable) open); }
          ++ [{ load_balance = labels (lib.filter (r: r.placed) open); }];
      }] ++ named;
      ${cfg.names.verify} = named;
    };
  };
  # A measurement is a build output, so it is filled in by a build rather than
  # read here.
  measured = r: "m${toString r.index}";
  fill = lib.concatMapStringsSep " | " (r: ".groups[${builtins.toJSON r.name}].measurement = \$${measured r}") releases;
  gatewayJson = pkgs.runCommand "enclavid-gateway.json" { nativeBuildInputs = [ pkgs.jq ]; } ''
    jq ${lib.concatMapStringsSep " " (r: "--rawfile ${measured r} ${r.built.measurement "api"}") releases} \
      ${lib.escapeShellArg (if releases == [ ] then "." else fill)} \
      ${pkgs.writeText "enclavid-table.json" (builtins.toJSON table)} >$out
    jq -e '[.groups[].measurement] | all(test("^[0-9a-f]{96}$"))' $out >/dev/null
    # The gateway lets one build on one part carry at most this many groups
    # (MOST_LABELS_PER_DOMAIN, crates/gateway/src/upstream/mod.rs); past it, a
    # group's legs are refused and its share of new sessions fails.
    jq -e '[.groups[].measurement] | group_by(.) | all(length <= 8)' $out >/dev/null || {
      echo "enclavid.releases: more than 8 run one api build, and the gateway takes at most 8 groups of a build on one host" >&2
      exit 1
    }
  '';

  issue = cfg.acme.issue;
  certificate = fleet.certificate {
    names = [ cfg.names.verify cfg.names.api ];
    inherit issue;
  };

  releaseServices = r: lib.listToAttrs (map
    (role: lib.nameValuePair "enclavid-${r.name}-${role}" (fleet.cvmService ({
      name = "${r.name}-${role}";
      image = r.built.image role;
      inherit (r.built) qemu;
      cid = cidOf r role;
      inherit (cfg.cvms.${role}) memory;
      # A disk per release: what one release's storage wrote, only that
      # release's api can open.
      disk = if role == "storage" then {
        path = "/var/lib/enclavid/${r.name}/storage.img";
        state = "enclavid/${r.name}";
        inherit (cfg.cvms.storage.disk) size;
      } else null;
      environment =
        let entries = lib.optional (role == "api") (legPorts r) ++ settingsEntry r role;
        in lib.optionalAttrs (entries != [ ]) { FW_CFG = lib.concatStringsSep " " entries; };
    } // lib.optionalAttrs (role == "api") {
      # The certificate its quotes are checked by, as the host keeps it.
      files.vcek = fleet.vcekPath;
      needs = [ "enclavid-vcek.service" ];
    } // lib.optionalAttrs (role == "hatch") {
      nic = fleet.netSocket "${r.name}-hatch";
      needs = [ "enclavid-${r.name}-hatch-net.service" ];
    })))
    roles)
  // {
    "enclavid-${r.name}-hatch-net" = fleet.netService {
      name = "${r.name}-hatch";
      inherit (cfg.hatch) nameserver;
    };
  };

  # A gateway keeps no configuration across a start: while it is up, its table
  # is pushed — again after every start, since the push is bound to it; and
  # when only the table changes, only the push runs again. Every gateway takes
  # the same table.
  gatewayServices = g:
    let
      unit = "enclavid-gateway-${g.name}";
      port = "http://${fleet.gatewayConfig g.index}";
    in
    {
      ${unit} = fleet.cvmService
        {
          name = "gateway-${g.name}";
          image = g.built.image "gateway";
          inherit (g.built) qemu;
          cid = gatewayCid g;
          inherit (cfg.cvms.gateway) memory;
        } // { unitConfig.Upholds = "${unit}-push.service"; };
      "${unit}-push" = {
        description = "Enclavid: push the gateway ${g.name} its configuration";
        bindsTo = [ "${unit}.service" ];
        after = [ "${unit}.service" ];
        enableDefaultPath = false;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${lib.getExe fleet.pushGateway} ${port} ${gatewayJson}";
          TimeoutStartSec = 150;
        };
      };
    } // lib.optionalAttrs issue.enable {
      # At every switch, which starts it, and every six hours, by its timer;
      # not at a push, which a gateway refusing its table is given again every
      # few seconds. A restarted gateway keeps its keys, and its push carries
      # the certificate for them. A run that fails is tried again half an hour
      # later, a refusal to validate the names too (on CAA, until the record
      # naming the account is in): two refusals an hour, far from the thousand
      # in a row that get the account paused. Nothing of the account is kept
      # here: its key is the gateway's, and the issuer finds the account by it
      # on every run.
      "enclavid-certificate-${g.name}" = {
        description = "Enclavid: keep the gateway ${g.name} on an issued certificate";
        # After every gateway's push, not only its own: the one callers reach
        # opens its public listener at its first push.
        after = map (o: "enclavid-gateway-${o.name}-push.service") gateways;
        enableDefaultPath = false;
        serviceConfig = {
          Type = "oneshot";
          # This gateway's certificate, validated through the gateway callers
          # reach, and pushed to it with its table.
          ExecStart = lib.concatStringsSep " " (
            [ (lib.getExe certificate) "--for" port ] ++ arming ++ [ "--push" gatewayJson ]
          );
          Restart = "on-failure";
          RestartSec = "30min";
          StateDirectory = "enclavid/certificates";
          StateDirectoryMode = "0700";
          TimeoutStartSec = 600;
        };
      };
    };

  # A role's settings, which every release's guest of that role takes.
  cvm = role: defaults: mkOption {
    description = "The ${role} guests' settings.";
    default = { };
    type = types.submodule {
      options = {
        memory = mkOption {
          # With its unit: the same string sizes the memory backend, where a
          # bare number is bytes rather than -m's MiB.
          type = types.strMatching "[1-9][0-9]*[MG]";
          default = defaults.memory;
          description = "Its memory, in MiB or GiB with the unit: 3072M, 3G.";
        };
      } // lib.optionalAttrs (defaults ? disk) {
        disk.size = mkOption {
          type = types.str;
          default = defaults.disk.size;
          description = "How large to make its volume; read only when it is made.";
        };
      } // lib.optionalAttrs (role != "gateway") {
        settings = mkOption {
          type = types.attrsOf types.ints.unsigned;
          default = { };
          example = { max-children = 8; composition-max-bytes = 536870912; };
          description = ''
            Its launch settings: how many, how much, how long — each a key the
            role knows (image/RUNNING.md lists them) and its value. Outside its
            measurement, so a change restarts the guest and changes no release;
            a key the role does not know stops its boot.
          '';
        };
      } // lib.optionalAttrs (role == "gateway") {
        tuning = {
          listener = mkOption {
            type = types.attrsOf types.ints.unsigned;
            default = { };
            example = { idle_timeout_ms = 60000; };
            description = ''
              The numbers its public listener keeps to — how many connections,
              how long each may wait for what — each a key the gateway's table
              takes under `tuning.listener` (crates/gateway/src/config/table.rs)
              and its value; one left out is the gateway build's own. Pushed
              with the table, outside its measurement, so a change restarts
              nothing; a key the gateway does not know, or a value it does not
              allow, has the push refused.
            '';
          };
          upstream = mkOption {
            type = types.attrsOf types.ints.unsigned;
            default = { };
            example = { response_timeout_ms = 150000; };
            description = ''
              The numbers it reaches api by — how long api has to start a
              response, how often a request is offered — likewise, under
              `tuning.upstream`.
            '';
          };
        };
      };
    };
  };

  # A list other modules add to, and which only the fleet reads.
  internalList = description: mkOption {
    type = types.listOf types.str;
    internal = true;
    inherit description;
  };
in
{
  options.enclavid = {
    names = {
      verify = mkOption {
        type = types.str;
        example = "verify.example.com";
        description = "The name applicants are sent to.";
      };
      api = mkOption {
        type = types.str;
        example = "api.example.com";
        description = "The name consumers call.";
      };
    };
    hatch = {
      authorize = mkOption {
        type = types.either (types.enum [ "none" ]) hookAddress;
        example = "tcp:127.0.0.1:9100";
        description = ''
          Who may call api as a consumer: `"none"`, for anyone who reaches it,
          with no credential asked for and every session created as no one's;
          or the address of the hook that says, from the `Authorization`
          header each call brings — `crates/hatch/hooks.openapi.yaml`. The
          principal it names is the one a session is kept under, and only
          calls naming it read the session back.
        '';
      };
      limits = mkOption {
        type = types.nullOr hookAddress;
        default = null;
        example = "tcp:127.0.0.1:9101";
        description = ''
          The address of the hook that gives each principal's limits, asked at
          every session created: whether it may go on — the hook counts how
          often — and the terms the session is held to. Null for none: sessions
          are created as fast as they are asked for, and held to the fleet's
          own ceilings.
        '';
      };
      nameserver = mkOption {
        type = types.nullOr (types.strMatching "([0-9]{1,3}[.]){3}[0-9]{1,3}");
        default = null;
        example = "192.0.2.53";
        description = ''
          The resolver the hatch looks up the registries, key brokers and
          webhooks consumers name at, as an IPv4 address its network reaches:
          not one on this host's loopback, which the hatch's network may not
          use. Required where a release's guests run on this host.
        '';
      };
    };
    variant = mkOption {
      type = types.enum [ "production" "debug" ];
      default = "production";
      description = ''
        Which images. Every guest writes what it logs to its serial console,
        /var/log/enclavid/NAME.serial; debug ones add the kernel's console and
        what their dependencies log.
      '';
    };
    public = {
      listen = mkOption {
        type = types.str;
        default = "tcp:0.0.0.0:443";
        description = "Where callers reach the gateway.";
      };
      proxyHeader = mkOption {
        type = types.bool;
        default = true;
        description = ''
          Whether the relay writes the PROXY header naming each caller. The
          gateway requires one, so turn this off only behind a front that writes
          its own — and then make sure nothing else reaches the relay.
        '';
      };
    };
    acme.issue = {
      enable = lib.mkEnableOption ''
        issuing and renewing the gateway's certificate from an ACME certificate
        authority, to an account whose key is the gateway's own, validated over
        TLS-ALPN-01 by the gateway. The certificate is checked every six hours
        and after every start of the gateway, and issued again when it lapses
        within `renewDays` or its issuer asks, is for another key than the
        gateway's, does not cover both names, or came from another `server`
      '';
      acceptTerms = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Agreement to the certificate authority's terms of service, which the
          gateway's account is opened under. Issuance needs it.
        '';
      };
      server = mkOption {
        type = types.str;
        default = "https://acme-v02.api.letsencrypt.org/directory";
        example = "https://acme-staging-v02.api.letsencrypt.org/directory";
        description = "The ACME directory the certificate is issued from.";
      };
      caBundle = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "A file of CA certificates the ACME server's own TLS is checked against — for a private ACME server.";
      };
      renewDays = mkOption {
        type = types.ints.positive;
        default = 30;
        description = "Issue again once fewer days than this remain.";
      };
    };
    startAtBoot = mkOption {
      type = types.bool;
      default = true;
      description = "Whether the fleet comes up when the host boots.";
    };
    cvms = {
      storage = cvm "storage" { memory = "2G"; disk.size = "12G"; };
      compile-worker = cvm "compile-worker" { memory = "8G"; };
      execution-worker = cvm "execution-worker" { memory = "10G"; };
      api = cvm "api" { memory = "3G"; };
      hatch = cvm "hatch" { memory = "1G"; };
      gateway = cvm "gateway" { memory = "2G"; };
    };

    releases = mkOption {
      internal = true;
      default = { main = { }; };
      description = ''
        The releases the gateway serves: this checkout, by default, as `main`.
        Where a module beside this one puts others — each a full set of guests
        with host ports and a storage disk of its own, reached under a gateway
        group of its name.
      '';
      type = types.attrsOf (types.submodule {
        options = {
          index = mkOption {
            type = types.ints.between 0 99;
            default = 0;
            description = "Fixes the release's guests' vsock context IDs and its host ports.";
          };
          src = mkOption {
            type = types.path;
            default = ../.;
            description = "The enclavid tree it is built from.";
          };
          draining = mkOption {
            type = types.bool;
            default = false;
            description = "Whether it takes no new session — the gateway places none on it, and a creation may not name it — while its links still route.";
          };
          placed = mkOption {
            type = types.bool;
            default = true;
            description = "Whether the gateway places on it the new sessions that name no release.";
          };
          nameable = mkOption {
            type = types.bool;
            default = false;
            description = "Whether a creation may name it, as a link names a release, to have its session there.";
          };
          authorize = mkOption {
            type = types.either (types.enum [ "none" ]) hookAddress;
            default = cfg.hatch.authorize;
            defaultText = lib.literalExpression "config.enclavid.hatch.authorize";
            description = ''
              Who may create a session on it, as `hatch.authorize` says for the
              host: its hatch asks this hook, so a release whose hook takes only
              some consumers refuses the rest, whichever release a creation
              names.
            '';
          };
          limits = mkOption {
            type = types.nullOr hookAddress;
            default = cfg.hatch.limits;
            defaultText = lib.literalExpression "config.enclavid.hatch.limits";
            description = "The hook that gives each principal's limits on it, as `hatch.limits` says for the host.";
          };
          guests = mkOption {
            type = types.bool;
            default = true;
            description = "Whether this host runs the release's guests, or only serves it from its gateway.";
          };
          entrances = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = ''
              The address of the host running the release, where a gateway on
              another host reaches its api over TCP; null when the gateway runs
              beside it and reaches it over vsock.
            '';
          };
        };
      });
    };
    gateways = mkOption {
      internal = true;
      default = { main = { }; };
      description = ''
        The gateways this host runs: this checkout's, by default, as `main`,
        where `public.listen` says. Where a module beside this one puts others
        — each a guest of its own, from its own tree, with a context ID and
        host ports fixed by its index and its public listener where it says —
        or none, on a host whose releases a gateway elsewhere serves. Every one
        takes the same table and keeps a certificate of its own; the one callers
        reach is the one serving.
      '';
      type = types.attrsOf (types.submodule {
        options = {
          index = mkOption {
            type = types.ints.between 0 99;
            default = 0;
            description = "Fixes the gateway's vsock context ID and its host ports.";
          };
          src = mkOption {
            type = types.path;
            default = ../.;
            description = "The enclavid tree it is built from.";
          };
          listen = mkOption {
            type = types.str;
            default = cfg.public.listen;
            description = "Where its public listener is reached, as host-relay names an address.";
          };
        };
      });
    };
    health = internalList "Where each guest that has one answers its health, as HOST:PORT on the host.";
    units = internalList "The units meant to stay up once the fleet is: every one but the certificate run.";
    memory = internalList "Every guest's memory, for the preflight to sum.";
    qemus = internalList "Every QEMU a guest boots under, for the preflight to try.";
    vsockPorts = internalList "Every vsock port on the host something of the fleet listens on.";
  };

  config = {
    nixpkgs.hostPlatform = "x86_64-linux";

    enclavid.health = map (r: lib.removePrefix "tcp:" r.listen)
      (map (g: (gatewayRelays g).health) gateways ++ map (r: (releaseRelays r).health) local);
    enclavid.units =
      lib.concatMap (g: [ "enclavid-gateway-${g.name}.service" "enclavid-gateway-${g.name}-push.service" ]) gateways
      ++ lib.optional (local != [ ]) "enclavid-vcek.service"
      ++ lib.concatMap (r: map (role: "enclavid-${r.name}-${role}.service") roles ++ [ "enclavid-${r.name}-hatch-net.service" ]) local
      ++ map (name: "enclavid-relay-${name}.service") (lib.attrNames relays);
    enclavid.memory = map (_: cfg.cvms.gateway.memory) gateways
      ++ lib.concatMap (_: map (role: cfg.cvms.${role}.memory) roles) local;
    enclavid.qemus = lib.unique (map (g: g.built.qemu) gateways ++ map (r: r.built.qemu) local);
    enclavid.vsockPorts =
      map (r: lib.removePrefix "vsock:" r.listen) (lib.filter (r: lib.hasPrefix "vsock:" r.listen) (lib.attrValues relays));

    # system-manager would otherwise take over /etc/passwd and /etc/group.
    services.userborn.enable = false;

    # The device every guest is reached through, at every boot.
    environment.etc."modules-load.d/enclavid.conf".text = "vhost_vsock\n";

    assertions =
      lib.concatMap
        (r: lib.concatLists (lib.mapAttrsToList
          (role: settings: map
            (setting: {
              assertion = lib.elem setting (r.built.cmdline role);
              message = "enclavid.releases.${r.name}: its image/cmdline/${role}/${cfg.variant} no longer carries ${setting}";
            })
            settings)
          (carried r)))
        local
      ++ lib.concatMap
        (g: map
          (setting: {
            assertion = lib.elem setting (g.built.cmdline "gateway");
            message = "enclavid.gateways.${g.name}: its image/cmdline/gateway/${cfg.variant} no longer carries ${setting}";
          })
          (gatewayCarried g))
        gateways
      ++ [
        {
          assertion = lib.all (r: r.guests || r.entrances != null) releases;
          message = "enclavid.releases: a release whose guests run on another host is reached at its entrances there";
        }
        {
          assertion =
            local == [ ]
            || (cfg.hatch.nameserver != null && !lib.hasPrefix "127." cfg.hatch.nameserver);
          message = "enclavid.hatch.nameserver: a hatch runs here, and looks names up at a resolver its network reaches — not one on this host's loopback";
        }
        {
          assertion = lib.all (r: r.guests || gatewayHere) releases;
          message = "enclavid.releases: a release is run here, or served by the gateway here";
        }
        {
          assertion = gatewayHere || lib.all (r: r.entrances != null) local;
          message = "enclavid.releases: with the gateway on another host, a release's api is reached at its entrances";
        }
        {
          assertion = !(cfg.cvms.hatch.settings ? authorize-hook-port || cfg.cvms.hatch.settings ? limits-hook-port);
          message = "enclavid.cvms.hatch.settings: the hooks' ports are the fleet's, from hatch.authorize and hatch.limits";
        }
        {
          assertion = lib.all (r: builtins.match "[a-z0-9-]{1,32}" r.name != null) releases;
          message = "enclavid.releases: a release's name is the gateway group it is reached under — 1 to 32 characters of a-z, 0-9 or -";
        }
        {
          assertion = lib.allUnique (map (r: r.index) releases);
          message = "enclavid.releases: every release needs an index of its own";
        }
        {
          assertion = lib.all (g: builtins.match "[a-z0-9-]{1,32}" g.name != null) gateways
            && lib.allUnique (map (g: g.index) gateways);
          message = "enclavid.gateways: every gateway needs an index of its own, and a name of 1 to 32 characters of a-z, 0-9 or -";
        }
        {
          assertion = lib.all (name: !(releaseSide ? ${name})) (lib.attrNames perGateway);
          message = "enclavid.releases: a release named gateway-<a gateway's name> would share its relays' names";
        }
        {
          assertion = lib.allUnique (map (s: s.port) timeServers);
          message = "enclavid: two of the releases and gateways here read one NTS server port as two servers (crates/timesync/servers)";
        }
        {
          assertion = lib.allUnique cfg.vsockPorts
            && lib.allUnique (map (r: r.listen) (lib.filter (r: lib.hasPrefix "tcp:" r.listen) (lib.attrValues relays)));
          message = "enclavid: two of the relays listen on one host port";
        }
        {
          assertion = !issue.enable || issue.acceptTerms;
          message = "enclavid.acme.issue: the gateway's account is opened under the certificate authority's terms of service — read them and set acceptTerms = true";
        }
      ];

    systemd.services = lib.mkMerge ([
      (lib.mapAttrs' (name: r: lib.nameValuePair "enclavid-relay-${name}" (fleet.relayService name r)) relays)
      (lib.mkIf (local != [ ]) { enclavid-vcek = fleet.vcekService; })
    ] ++ map releaseServices local ++ map gatewayServices gateways);

    # Every six hours, which is how often Let's Encrypt asks to be asked when a
    # certificate should be renewed — an early renewal it asks for ahead of
    # revoking some is seen within the day it gives.
    systemd.timers = lib.mkIf issue.enable (lib.listToAttrs (map
      (g: lib.nameValuePair "enclavid-certificate-${g.name}" {
        description = "Enclavid: check the gateway ${g.name}'s certificate every six hours";
        wantedBy = [ "enclavid-fleet.target" ];
        partOf = [ "enclavid-fleet.target" ];
        timerConfig = {
          OnCalendar = "00/6:00";
          RandomizedDelaySec = "30min";
          Persistent = true;
        };
      })
      gateways));

    # Members join a target through their own `wantedBy`, so a target's text
    # does not change when the fleet does — and a target is never restarted
    # under the units that are part of it.
    systemd.targets = {
      enclavid-host.description = "Enclavid host side: the relays and the hatches' networks";
      enclavid-fleet = {
        description = "Enclavid fleet: the confidential VMs, and the host side they reach";
        wants = [ "enclavid-host.target" ];
        after = [ "enclavid-host.target" ];
        wantedBy = lib.optional cfg.startAtBoot "system-manager.target";
      };
    };
  };
}
