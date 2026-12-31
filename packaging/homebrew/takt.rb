class Takt < Formula
  desc "The Anti-Vibe-Coding Studio: pure-Rust autonomous coding workbench with sealed tests, BLAKE3 locks, hostile fuzzing & inline MCP/Skills"
  homepage "https://github.com/marolinik/takt"
  version "2.4.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/marolinik/takt/releases/download/v2.4.0/takt-aarch64-apple-darwin.tar.gz"
    else
      url "https://github.com/marolinik/takt/releases/download/v2.4.0/takt-x86_64-apple-darwin.tar.gz"
    end
  end

  on_linux do
    url "https://github.com/marolinik/takt/releases/download/v2.4.0/takt-x86_64-unknown-linux-gnu.tar.gz"
  end

  def install
    bin.install "takt"
  end

  test do
    assert_match "2.4.0", shell_output("#{bin}/takt --version")
  end
end
