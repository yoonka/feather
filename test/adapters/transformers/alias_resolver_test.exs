defmodule FeatherAdapters.Transformers.Simple.AliasResolverTest do
  use ExUnit.Case, async: true
  doctest FeatherAdapters.Transformers.Simple.AliasResolver

  alias FeatherAdapters.Transformers.FileBasedAliasResolver
  alias FeatherAdapters.Transformers.Simple.{AliasResolver, AliasResolverWithSRS}

  # The session hands recipients over with the domain lowercase and in
  # A-labels; alias maps match whatever case and script they were written in.
  @aliases %{
    "info@пример.рф" => ["anna@Пример.рф", "bob@example.com"],
    "sales@Example.com" => "carol@example.com"
  }

  test "AliasResolver matches keys and converts targets" do
    meta = %{to: ["info@xn--e1afmkfd.xn--p1ai", "sales@example.com"]}

    assert %{to: ["anna@xn--e1afmkfd.xn--p1ai", "bob@example.com", "carol@example.com"]} =
             AliasResolver.transform(meta, aliases: @aliases)
  end

  test "AliasResolverWithSRS does too" do
    meta = %{to: ["info@xn--e1afmkfd.xn--p1ai"], from: "x@sender.test"}

    assert %{to: ["anna@xn--e1afmkfd.xn--p1ai", "bob@example.com"]} =
             AliasResolverWithSRS.transform(meta,
               aliases: @aliases,
               local_domains: ["xn--e1afmkfd.xn--p1ai", "example.com"]
             )
  end

  @tag :tmp_dir
  test "FileBasedAliasResolver does too", %{tmp_dir: dir} do
    path = Path.join(dir, "aliases")
    File.write!(path, "info@пример.рф: anna@Пример.рф\nsales@Example.com: carol@example.com\n")
    meta = %{to: ["info@xn--e1afmkfd.xn--p1ai", "sales@example.com"]}

    assert %{to: ["anna@xn--e1afmkfd.xn--p1ai", "carol@example.com"]} =
             FileBasedAliasResolver.transform(meta, alias_file: path, reload_interval: 0)
  end
end
