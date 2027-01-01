class Takt < Formula
  desc "Pure-Rust verification-driven coding workbench with sealed hidden checks, Ed25519 proofs, hostile fuzzing & inline MCP/Skills"
  homepage "https://github.com/marolinik/takt"
  version "3.1.0"
  license "Apache-2.0"

  # NOTE: Release automation populates exact sha256 digests from SHA256SUMS.txt before publishing a tap update.
  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/marolinik/takt/releases/download/v3.1.0/takt-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_AARCH64_APPLE_DARWIN"
    else
      url "https://github.com/marolinik/takt/releases/download/v3.1.0/takt-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_WITH_RELEASE_SHA256_X86_64_APPLE_DARWIN"
    end
  end

  on_linux do
    url "https://github.com/marolinik/takt/releases/download/v3.1.0/takt-x86_64-unknown-linux-gnu.tar.gz"
    sha256 "REPLACE_WITH_RELEASE_SHA256_X86_64_UNKNOWN_LINUX_GNU"
  end

  def install
    bin.install "takt"
  end

  test do
    assert_match "3.1.0", shell_output("#{bin}/takt --version")
  end
end
