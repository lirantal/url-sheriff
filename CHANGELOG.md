# url-sheriff

## 2.0.1

### Patch Changes

- db9b067: Reject IPv4-compatible IPv6 addresses (`::/96`), such as `http://[::127.0.0.1]/`

## 2.0.0

### Major Changes

- 73c0a1c: Default URL validation to HTTP and HTTPS, reject hostless URLs and empty DNS results, and make empty or cleared scheme configuration restore the secure defaults.

## 1.0.1

### Patch Changes

- 004d18b: Resolve IPv6 records when custom DNS resolvers are configured and validate IPv6 literals directly.

## 1.0.0

### Major Changes

- f6f83a1: Introducing URL Sheriff to mitigate SSRF
