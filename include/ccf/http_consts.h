// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

namespace ccf::http
{
  namespace headers
  {
    // All HTTP headers are expected to be lowercase
    static constexpr auto ACCEPT = "accept";
    static constexpr auto ALLOW = "allow";
    static constexpr auto AUTHORIZATION = "authorization";
    static constexpr auto CACHE_CONTROL = "cache-control";
    static constexpr auto CONTENT_LENGTH = "content-length";
    static constexpr auto CONTENT_RANGE = "content-range";
    static constexpr auto CONTENT_TYPE = "content-type";
    static constexpr auto HOST = "host";
    static constexpr auto LOCATION = "location";
    static constexpr auto RANGE = "range";
    static constexpr auto ETAG = "etag";
    static constexpr auto IF_NONE_MATCH = "if-none-match";
    static constexpr auto REPR_DIGEST = "repr-digest";
    static constexpr auto RETRY_AFTER = "retry-after";
    static constexpr auto WANT_REPR_DIGEST = "want-repr-digest";
    static constexpr auto WWW_AUTHENTICATE = "www-authenticate";

    static constexpr auto CCF_TX_ID = "x-ms-ccf-transaction-id";
    static constexpr auto CCF_SNAPSHOT_NAME = "x-ms-ccf-snapshot-name";
    static constexpr auto CCF_LEDGER_CHUNK_NAME = "x-ms-ccf-ledger-chunk-name";
    static constexpr auto CCF_LEDGER_CHUNK_KIND = "x-ms-ccf-ledger-chunk-kind";
  }

  namespace headervalues::contenttype
  {
    static constexpr auto JSON = "application/json";
    static constexpr auto TEXT = "text/plain";
    static constexpr auto OCTET_STREAM = "application/octet-stream";
    static constexpr auto COSE = "application/cose";
    static constexpr auto JAVASCRIPT = "text/javascript";
    static constexpr auto CBOR = "application/cbor";
  }

  namespace auth
  {
    static constexpr auto BEARER_AUTH_SCHEME = "Bearer";
  }
}