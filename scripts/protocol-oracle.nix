let
  revision = "5d2b81a7a3be3e2f832879028e4d60abbf58e9a0";
  source = builtins.fetchTarball {
    url = "https://github.com/NixOS/nixpkgs/archive/${revision}.tar.gz";
    sha256 = "sha256-3GnIGIy15bMduoS9RnWqKTmsJLWThla42UFtm0S7+us=";
  };
  pkgs = import source {
    config = { };
    overlays = [ ];
  };
in
assert pkgs.libtorrent-rasterbar.version == "2.1.2";
pkgs.python3.withPackages (pythonPackages: [ pythonPackages.libtorrent-rasterbar ])
