# Homebrew formula for Hybridbox (hbx) v0.3.6.
# Anchored strictly to GitHub Release v0.3.6 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.6"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.6/hbx-darwin-arm64",
          using: :nounzip
      sha256 "5bc49a1c323bebfb910ce9c4d8a86ffa3aee002be36bbfef220cdf15c33b3ad6"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.6/hbx-linux-amd64",
          using: :nounzip
      sha256 "36b53d04b935233f0209423659864db47673aa4e84329be61dd630068744a2a3"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.6/hbx-linux-arm64",
          using: :nounzip
      sha256 "33648c893ca070b11f273cbd0bbc77b1c50db5dfa90f329343967a57e6039fd4"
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
