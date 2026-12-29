# Homebrew formula for Hybridbox (hbx) v0.3.5.
# Anchored strictly to GitHub Release v0.3.5 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.5"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.5/hbx-darwin-arm64",
          using: :nounzip
      sha256 "3c3c86f2ec5795c14b24b15583a4f8e2eb5c7f5fba9a0007069fe5287157e6ae"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.5/hbx-linux-amd64",
          using: :nounzip
      sha256 "03ac323f2f6fdc98adf20fa6c3bff0f9e03ce6766f18effbeab7a5001f37e71b"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.5/hbx-linux-arm64",
          using: :nounzip
      sha256 "db2b68af42141e8ad2da8939fad69a89f9856089bcfaa9cd706bda8d3d42bc2b"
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
