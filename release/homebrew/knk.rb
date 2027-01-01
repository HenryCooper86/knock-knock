# Made by release/homebrew.go in HenryCooper86/knock-knock, and on the signed
# list of checksums of release VERSION. Change it there, not here.
class Knk < Formula
  desc "Private network between your devices, with a server you need not trust"
  homepage "https://knock.bionicloud.net"
  url "URL"
  sha256 "SHA256"
  license "MIT"

  depends_on "go" => :build

  def install
    ENV["CGO_ENABLED"] = "0" # as in the programs of the release
    system "go", "build", *std_go_args, "./cmd/knk"
  end

  def caveats
    <<~EOS
      To keep this device connected, also after a restart:
        sudo #{opt_bin}/knk service install
      The service has a copy of its own. After each "brew upgrade", give it the new one:
        sudo #{opt_bin}/knk service update
      Before you uninstall:
        sudo #{opt_bin}/knk service remove
    EOS
  end

  test do
    assert_equal "knk #{version}", shell_output("#{bin}/knk version").strip
  end
end
