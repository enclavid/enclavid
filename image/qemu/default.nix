# The host QEMU every image is launched under, as an overlay on the image pin:
# nixpkgs' own build, held at the first release with AMD's Secure TSC series.
#
# QEMU is not something a guest trusts — a host can start a guest under any
# QEMU it likes. What QEMU decides is the launch, and the launch is measured: a
# guest started without Secure TSC has `sev_features` other than the ones
# `launch.guestFeatures` names, so its digest is not the one in the ID block and
# the firmware refuses it.
#
# 11.2 is the first release whose `sev-snp-guest` has the `secure-tsc` and
# `tsc-frequency` properties.
final: prev: {
  qemu_kvm = prev.qemu_kvm.overrideAttrs (finalAttrs: old: {
    version = "11.2.0";
    src = final.fetchurl {
      url = "https://download.qemu.org/qemu-${finalAttrs.version}.tar.xz";
      sha256 = "baae6eac4a6dbeffaff194e23f0fe7f72514480071bb2d0f0e9b70c3b4aaded5";
    };
    # The pin's recipe is 11.1's: its fix for building the TLS migration tests
    # without libtasn1 is in 11.2 already.
    patches = builtins.filter (
      p: baseNameOf (toString p) != "fix-tls-tests-without-tasn1.patch"
    ) old.patches;
  });
}
