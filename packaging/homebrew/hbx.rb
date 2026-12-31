# Homebrew formula for Hybridbox (hbx) v0.3.8.
# Anchored strictly to GitHub Release v0.3.8 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.8"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.8/hbx-darwin-arm64",
          using: :nounzip
      sha256 "12e3929fe96e744e1e387d5e98a4322afbf3f18ace9ece23a7325926fb8d8b4e"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.8/hbx-linux-amd64",
          using: :nounzip
      sha256 "fbf5e73c837fd734d79cdae90ad609cd9f426185f5a314cdbbd1aa17148a0aa7"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.8/hbx-linux-arm64",
          using: :nounzip
      sha256 "ba8b93eab42ee1d1646c87c02edb9c0b154db7c96db845ed457ee2abe1c9ee82"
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
