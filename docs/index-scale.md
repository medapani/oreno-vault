# 登録件数別の索引ベンチマーク

1万・10万・100万・1,000万件の合成登録を使い、通常索引と2本の並び順索引の読み取りを測定しました。Vaultの登録上限は10万件です。100万件と1,000万件の測定値は規模による違いを比較するために掲載しています。

- 測定環境は Apple M4、メモリ16 GiB、macOS 27.2.1 arm64、APFSのSSD、Go 1.27.4。
- 登録名は固定長のASCII、更新日時は各登録で異なります。本文とゴミ箱の登録は作成せず、通常索引と2本の並び順索引を暗号化しました。
- データはHMAC順にまとめて挿入し、bboltのページ充填率を0.85に設定しました。通常の登録・削除を繰り返した場合の断片化や、長い名前に伴う容量・性能差は含みません。
- CLIの時間には起動とパスワード認証を含みます。ファイルキャッシュの消去は行わず、各コマンドを順番に実行しました。最大RSSにはDBのメモリマップが含まれます。

## 実測値

| 測定項目 | 1万件 | 10万件 | 100万件 | 1,000万件 |
| --- | ---: | ---: | ---: | ---: |
| 索引DBのサイズ | 8.0 MiB | 86.9 MiB | 716.1 MiB | 6.94 GiB |
| 合成索引の生成 | 0.09秒 | 0.71秒 | 6.88秒 | 80.74秒 |
| `usage` の全件集計 | 0.04秒 | 0.13秒 | 1.02秒 | 15.76秒 |
| NAME順の部分一致（1件表示） | 0.08秒 | 0.55秒 | 5.20秒 | 91.59秒 |
| UPDATED順の部分一致（1件表示） | 0.08秒 | 0.55秒 | 5.25秒 | 76.45秒 |
| NAME順の全件出力（`/dev/null`） | 0.09秒 | 0.64秒 | 6.39秒 | 100.81秒 |
| 名前を指定した索引の直接検索 | 1.63〜1.73 µs | 1.91〜2.06 µs | 2.45〜2.52 µs | 3.07〜3.40 µs |
| 全件出力時の最大RSS | 144 MiB | 209 MiB | 848 MiB | 5.74 GiB |
| 全件出力時のpeak memory footprint | 133 MiB | 133 MiB | 134 MiB | 136 MiB |

合成索引の生成は一括投入によるものです。通常の `add` や `note` の登録時間はこの表の対象外です。

`list` は表示条件に合わない登録も認証するため、結果が1件でも全件を走査します。2つのソート基準は順次計測しており、実行順やOSのキャッシュが異なるので、所要時間の差はソート基準自体の速度差を示しません。

索引の直接検索は、認証済みセッションで20,000回ずつ3回測った1件あたりの平均の範囲です。名前の組み立てを含み、CLIの起動、パスワード認証、本文I/Oは含みません。1件あたりのヒープ割り当ては1万件で1,960 B（29回）、10万件以上で2,056 B（31回）でした。

## 再現手順（macOS）

普段のVaultと別の非公開一時フォルダに生成します。下記の手順では1〜100,000件を生成できます。10万件の索引DBに約87 MiBを使用するほか、テストバイナリなどの空き容量も必要です。生成した索引と測定専用の鍵・パスワードはフォルダに残ります。

```sh
scale_count=100000 # 1〜100000
scale_dir=$(mktemp -d /tmp/ovault-scale.XXXXXXXX)
go test -c -o "$scale_dir/index-test" ./internal/vault
go build -o "$scale_dir/ovault" .
OVAULT_SCALE_DIR="$scale_dir" OVAULT_SCALE_COUNT="$scale_count" \
  "$scale_dir/index-test" -test.run '^TestBuildScaleIndex$' -test.v -test.timeout=30m

measure() {
  /usr/bin/time -l "$scale_dir/ovault" --dir "$scale_dir/index" \
    --key-file "$scale_dir/key" --password-file "$scale_dir/password" "$@"
}

measure usage
target=$(printf 'entry-%08d' "$scale_count")
measure list "$target"
measure list --updated "$target"
measure list >/dev/null
OVAULT_SCALE_DIR="$scale_dir" "$scale_dir/index-test" \
  -test.run '^$' -test.bench '^BenchmarkScaleIndexLookup$' \
  -test.benchtime=20000x -test.count=3
```

測定が終了したら、不要になった一時フォルダの内容を確認して削除してください。合成索引には実際の本文がないため、`get`、`backup`、`verify --full` の測定には使えません。
