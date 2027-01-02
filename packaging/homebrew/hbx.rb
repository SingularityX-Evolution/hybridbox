# Homebrew formula for Hybridbox (hbx) v0.3.11.
# Anchored strictly to GitHub Release v0.3.11 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.11"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.11/hbx-darwin-arm64",
          using: :nounzip
      sha256 "1cc6e23765f104bf3092691e57ab0fed45157ef4127ed85098e6a10a3eb95dab"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.11/hbx-linux-amd64",
          using: :nounzip
      sha256 "6920c5f0f6d04cb6f333ded311467a1048fd7c5a81a358028b2b5acb7a9fe272"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.11/hbx-linux-arm64",
          using: :nounzip
      sha256 "b78a7386edd0a527412278f898a610d87c93a93f5d9c44039d6c8f0f09decfbd"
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
