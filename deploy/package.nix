# nix build -f deploy/package.nix
{ pkgs ? import (fetchTarball
    "https://github.com/NixOS/nixpkgs/archive/dc6ea0273c338051f4e9a3cbfc6f6525e1a04aa0.tar.gz")
    { system = "x86_64-linux"; config = { }; overlays = [ ]; } }:
let
  inherit (pkgs) lib;
  model = pkgs.fetchurl {
    url = "https://huggingface.co/OwenElliott/image-safety-classifier-s/resolve/68667681a0a99593d9d1abcc70d83b6a400e6406/onnx/image-safety-classifier-s.onnx";
    sha256 = "fef443ed68ae25ed693b6fef9e456071692ed3963cff4168acb39c3de6f017e7";
  };
  zato = pkgs.buildGoModule {
    pname = "zato";
    version = "0.1";
    # Only code, so data/ (password hash, secret key) can never end up in the package.
    src = lib.fileset.toSource {
      root = ../.;
      fileset = lib.fileset.unions ([ ../go.mod ../go.sum ../static ../templates ]
        ++ map (n: ../. + "/${n}") (lib.filter (n: lib.hasSuffix ".go" n && !lib.hasSuffix "_test.go" n)
          (lib.attrNames (builtins.readDir ../.))));
    };
    vendorHash = "sha256-Fe+vBYVUwAswmjN/NWXK8r2QmVebwXQ5clCvV0pLaJg=";
    doCheck = false; # tests need the downloaded lists; deploy.sh runs them first
  };
in
pkgs.runCommand "zato-release" { nativeBuildInputs = [ pkgs.makeWrapper ]; } ''
  mkdir -p $out/bin $out/share/units
  makeWrapper ${zato}/bin/zato $out/bin/zato --set ORT_LIB ${lib.getLib pkgs.onnxruntime}/lib/libonnxruntime.so
  install -m755 ${../fetch.sh} $out/bin/zato-lists
  patchShebangs $out/bin/zato-lists
  wrapProgram $out/bin/zato-lists --set PATH ${lib.makeBinPath (with pkgs; [ curl gzip coreutils findutils ])}
  ln -s ${pkgs.cloudflared}/bin/cloudflared $out/bin/cloudflared
  ln -s ${model} $out/share/model.onnx
  cp -r ${../config} $out/share/config
  cp ${./zato.service} $out/share/units/zato.service
  cp ${./zato-scan.service} $out/share/units/zato-scan.service
  cp ${./zato-tunnel.service} $out/share/units/zato-tunnel.service
  cp ${./zato-lists.service} $out/share/units/zato-lists.service
  cp ${./zato-lists.timer} $out/share/units/zato-lists.timer
  cp ${./sysusers.conf} $out/share/sysusers.conf
''
