// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.
#pragma once

#include "ccf/ds/locking.h"
#include "ccf/indexing/strategies/visit_each_entry_in_map.h"
#include "ccf/seq_no_collection.h"

#include <format>
#include <iterator>
#include <unordered_map>

namespace ccf::indexing::strategies
{
  // Simple in-memory Strategy used by indexing unit tests.
  class SeqnosByKey_InMemory_Untyped : public VisitEachEntryInMap
  {
  protected:
    std::unordered_map<ccf::ByteVector, SeqNoCollection> seqnos_by_key;
    ccf::ds::Mutex lock;

    void visit_entry(
      const ccf::TxID& tx_id,
      const ccf::ByteVector& k,
      const ccf::ByteVector& v) override
    {
      (void)v;
      std::lock_guard<ccf::ds::Mutex> guard(lock);
      seqnos_by_key[k].insert(tx_id.seqno);
    }

    std::optional<SeqNoCollection> get_write_txs_impl(
      const ccf::ByteVector& serialised_key,
      ccf::SeqNo from,
      ccf::SeqNo to,
      std::optional<size_t> max_seqnos = std::nullopt)
    {
      std::lock_guard<ccf::ds::Mutex> guard(lock);
      const auto it = seqnos_by_key.find(serialised_key);
      if (it != seqnos_by_key.end())
      {
        SeqNoCollection& seqnos = it->second;
        auto from_it = seqnos.lower_bound(from);
        auto to_it = from_it;

        if (
          max_seqnos.has_value() &&
          static_cast<size_t>(std::distance(from_it, seqnos.end())) >
            *max_seqnos)
        {
          std::advance(to_it, *max_seqnos);
        }
        else
        {
          to_it = seqnos.upper_bound(to);
        }

        SeqNoCollection sub_range(from_it, to_it);
        return sub_range;
      }

      return SeqNoCollection();
    }

  public:
    SeqnosByKey_InMemory_Untyped(const std::string& map_name_) :
      VisitEachEntryInMap(map_name_, "SeqnosByKey")
    {}
  };

  template <typename M>
  class SeqnosByKey_InMemory : public SeqnosByKey_InMemory_Untyped
  {
  public:
    SeqnosByKey_InMemory(const M& map) :
      SeqnosByKey_InMemory_Untyped(map.get_name())
    {}

    std::optional<SeqNoCollection> get_write_txs_in_range(
      const typename M::Key& key,
      ccf::SeqNo from,
      ccf::SeqNo to,
      std::optional<size_t> max_seqnos = std::nullopt)
    {
      if (to < from)
      {
        throw std::logic_error(
          std::format("Range goes backwards: {} -> {}", from, to));
      }

      if (to > current_txid.seqno)
      {
        return std::nullopt;
      }

      return get_write_txs_impl(
        M::KeySerialiser::to_serialised(key), from, to, max_seqnos);
    }

    std::optional<SeqNoCollection> get_all_write_txs(const typename M::Key& key)
    {
      std::lock_guard<ccf::ds::Mutex> guard(current_txid_lock);
      return get_write_txs_in_range(key, 0, current_txid.seqno);
    }
  };
}
