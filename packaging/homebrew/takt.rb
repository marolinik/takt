class Takt < Formula
  desc "Pure-Rust verification-driven coding workbench with sealed hidden checks, Ed25519 proofs, hostile fuzzing & inline MCP/Skills"
  homepage "https://github.com/marolinik/takt"
  version "3.1.0"
  license "Apache-2.0"

  # Verified SHA-256 digests from official v3.1.0 GitHub Release SHA256SUMS.txt
  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/marolinik/takt/releases/download/v3.1.0/takt-aarch64-apple-darwin.tar.gz"
      sha256 "f3d21d6c2e7a198899dc44f2281b359559e54d32d95bdc3b1df6a0997a27a560"
    else
      url "https://github.com/marolinik/takt/releases/download/v3.1.0/takt-x86_64-apple-darwin.tar.gz"
      sha256 "c9664a46603a47a429380164772d0047cea305aa69adf55187df1f2a960a31ff"
    end
  end

  on_linux do
    url "https://github.com/marolinik/takt/releases/download/v3.1.0/takt-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "0cee7a51d54b17dd9240fbd38365fb2a711dfef79a4b29a174eb7b0b4e93ef7d"
  end

  def install
    bin.install "takt"
  end

  test do
    assert_match "3.1.0", shell_output("#{bin}/takt --version")
  end
end
