# Homebrew formula for Hybridbox (hbx) v0.3.10.
# Anchored strictly to GitHub Release v0.3.10 binaries and SHA256SUMS.
# No background services, no post-install hooks, and no telemetry.
class Hbx < Formula
  desc "Self-hosted microVM sandbox CLI for AI coding agents and developers"
  homepage "https://hybridbox.singularity-x.ai/"
  version "0.3.10"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.10/hbx-darwin-arm64",
          using: :nounzip
      sha256 "f9c5de5907250ded61b4dbe5db79cf4dde41bb027ee3563752dc4c8ec5b4b18b"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.10/hbx-linux-amd64",
          using: :nounzip
      sha256 "cd7fff700a8b8d56350831a08d2d72e629890a45d94233fbf7f2faf441307ea5"
    end

    on_arm do
      url "https://github.com/SingularityX-Evolution/hybridbox/releases/download/v0.3.10/hbx-linux-arm64",
          using: :nounzip
      sha256 "8a980a1ab580d16d4ab83fde5e14647675cd486ca25647b1dd3a49d8ad10ba21"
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
