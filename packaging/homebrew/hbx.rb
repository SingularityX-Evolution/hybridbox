# Homebrew formula for Hybridbox (hbx) v0.2.0.
# Anchored strictly to GitHub Release v0.2.0 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.2.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.2.0/hbx-darwin-arm64",
          using: :nounzip
      sha256 "9c0973a8c1a6c2410e5f14ce9338d9b29dea4c42bf3f3c196498bacd002da57f"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.2.0/hbx-linux-amd64",
          using: :nounzip
      sha256 "a258395750974f8b942107f690c92204f5ddc5ec86e602b87e935da86616f9e0"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.2.0/hbx-linux-arm64",
          using: :nounzip
      sha256 "e3a30715b97e344b46c9ed4d42ebb9e4c16eaedb78a2cf1f6be9c231c3538ea2"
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
