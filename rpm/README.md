# RPM packaging

## English

The [spec](rustnet.spec) builds the tagged release. Starting with `1.7.0-2`
(extended to openSUSE in `1.8.0-2`), it includes a Fedora and openSUSE aarch64
build workaround for libbpf 1.7.0: its private `linux/types.h` lacks the
`__s128` and `__u128` types required by Linux 7.3 headers.
`LIBBPF_SYS_EXTRA_CFLAGS` includes the upstream-compatible typedefs only while
compiling libbpf-sys, preserving any existing extra flags (and is exported in
openSUSE's `%install` phase too so `%{cargo_install}` does not rebuild
libbpf-sys without the header).

Remove the workaround once the release's libbpf-sys dependency includes
[upstream fix f90a9c487d75](https://github.com/libbpf/libbpf/commit/f90a9c487d7542d91fa584b83b6a624a4fbeb341).
It does not change the RustNet version or disable eBPF.

## 简体中文

[spec 文件](rustnet.spec) 构建带版本标签的发布源码。从 `1.7.0-2` 起（并在 `1.8.0-2`
扩展到 openSUSE），其中包含针对 Fedora 与 openSUSE aarch64 的 libbpf 1.7.0
构建兼容措施：其私有 `linux/types.h` 缺少 Linux 7.3 头文件所需的 `__s128` 和
`__u128` 类型。通过 `LIBBPF_SYS_EXTRA_CFLAGS`，仅在编译 libbpf-sys 时包含与上游一致的类型定义，并保留已有的额外编译参数（在 openSUSE 的 `%install` 阶段也会导出相同的环境变量，以避免 `%{cargo_install}` 在缺少该头文件的情况下重新编译 libbpf-sys）。

当发布版本依赖的 libbpf-sys 包含上述上游修复 f90a9c487d75 后，应移除此措施。
此措施不改变 RustNet 版本，也不禁用 eBPF。

## 日本語

[spec ファイル](rustnet.spec) はリリースタグのソースをビルドします。`1.7.0-2` 以降
（`1.8.0-2` で openSUSE にも適用）、Fedora および openSUSE aarch64 向けに
libbpf 1.7.0 のビルド互換処理を含めています。同梱の `linux/types.h` には Linux 7.3
のヘッダーが必要とする `__s128` と `__u128` がありません。`LIBBPF_SYS_EXTRA_CFLAGS`
で既存の追加フラグを保持しつつ、libbpf-sys のコンパイル時だけ上流と同じ型定義を読み込みます
（openSUSE の `%install` でも同じ環境変数をエクスポートし、`%{cargo_install}` がヘッダーなしで
libbpf-sys を再ビルドしないようにしています）。

リリースが使用する libbpf-sys に上記の上流修正 f90a9c487d75 が含まれたら、
この互換処理を削除してください。RustNet のバージョンは変更せず、eBPF も無効にしません。
