# Homebrew formula for Hybridbox (hbx) v0.3.0.
# Anchored strictly to GitHub Release v0.3.0 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.0/hbx-darwin-arm64",
          using: :nounzip
      sha256 "1d2dd4791343e09b2c6fb0e219add26c140e695e4b2452d3c913038595352910"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.0/hbx-linux-amd64",
          using: :nounzip
      sha256 "61c552703cd3ac53312e4163f4d1f6960b95f3eee8696c8b847ef6996b349b4a"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.0/hbx-linux-arm64",
          using: :nounzip
      sha256 "89d6af16c0da6107dc3b559caf9bd58fc87d3f331a8460aee536b99b35926e1a"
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
