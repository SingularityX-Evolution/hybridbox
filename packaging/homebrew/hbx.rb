# Homebrew formula for Hybridbox (hbx) v0.3.12.
# Anchored strictly to GitHub Release v0.3.12 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.12"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.12/hbx-darwin-arm64",
          using: :nounzip
      sha256 "2558b6a3ac56b6e7c24bc87f8168f4235d3a191467ab5df7b2293fe304efd7e3"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.12/hbx-linux-amd64",
          using: :nounzip
      sha256 "0504ba1c581bfdd2c268c2996e7ea8cc27e1cc4f733b37d87145dac048b1d136"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.12/hbx-linux-arm64",
          using: :nounzip
      sha256 "8ad27a7c4fa626b619b1c270385b25c498478b8b86cbbfe7b7c210b42f5df3b3"
    end
  end

  def install
    binary = if OS.mac? && Hardware::CPU.arm?
      "hbx-darwin-arm64"
    elsif OS.linux? && Hardware::CPU.intel?
      "hbx-linux-amd64"
    elsif OS.linux? && Hardware::CPU.arm?
      "hbx-linux-arm64"
    else
      odie "Unsupported platform for prebuilt hbx #{version}. Build from source with Go 1.27.2."
    end

    bin.install binary => "hbx"
  end

  test do
    output = shell_output("#{bin}/hbx version")
    assert_match "hbx v#{version}", output
  end
end
