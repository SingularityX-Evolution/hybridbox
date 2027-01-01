# Homebrew formula for Hybridbox (hbx) v0.3.9.
# Anchored strictly to GitHub Release v0.3.9 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.9"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.9/hbx-darwin-arm64",
          using: :nounzip
      sha256 "98c402beb846471e815dd1f4dcdbc6586cc041d3ef8169c069ed7366801e1e5d"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.9/hbx-linux-amd64",
          using: :nounzip
      sha256 "e105a1f31e2b60741423da942d691b0154067d9f694fb8417703325397ededc1"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.9/hbx-linux-arm64",
          using: :nounzip
      sha256 "939fa2b6fe50a430e4a66c123ffb368a18d6eba6153020c430c08328bda6006e"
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
