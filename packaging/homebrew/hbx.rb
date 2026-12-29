# Homebrew formula for Hybridbox (hbx) v0.3.2.
# Anchored strictly to GitHub Release v0.3.2 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.2"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.2/hbx-darwin-arm64",
          using: :nounzip
      sha256 "304123802d857c881b71092dddc75ef5e8e87658127843db41de2d690fd72b27"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.2/hbx-linux-amd64",
          using: :nounzip
      sha256 "315fac73adc646f3e93abcad301fa6768de3e3bc56550ce27a0ac12df707cada"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.2/hbx-linux-arm64",
          using: :nounzip
      sha256 "bd33fb44b78d12c43d796b8106144d207b8fdedc99c58e68ae604534295de627"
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
