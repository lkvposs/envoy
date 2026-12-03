// Benchmark for matching a peer certificate against a long OR list of authenticated principals.

#include <string>
#include <vector>

#include "envoy/config/rbac/v3/rbac.pb.h"

#include "source/common/memory/stats.h"
#include "source/extensions/filters/common/rbac/matchers.h"

#include "test/mocks/network/mocks.h"
#include "test/mocks/server/server_factory_context.h"
#include "test/mocks/ssl/mocks.h"
#include "test/mocks/stream_info/mocks.h"
#include "test/test_common/utility.h"

#include "benchmark/benchmark.h"

namespace Envoy {
namespace Extensions {
namespace Filters {
namespace Common {
namespace RBAC {
namespace {

constexpr absl::string_view TrustDomain = "spiffe://td.example.com";

// Returns plain values so that the benchmark measures matching rather than mock dispatch.
class FakeSslConnectionInfo : public Ssl::MockConnectionInfo {
public:
  FakeSslConnectionInfo(std::vector<std::string> uri_sans, std::string subject)
      : uri_sans_(std::move(uri_sans)), subject_(std::move(subject)) {}

  absl::Span<const std::string> uriSanPeerCertificate() const override { return uri_sans_; }
  absl::Span<const std::string> dnsSansPeerCertificate() const override { return {}; }
  const std::string& subjectPeerCertificate() const override { return subject_; }

private:
  const std::vector<std::string> uri_sans_;
  const std::string subject_;
};

class FakeConnection : public Network::MockConnection {
public:
  explicit FakeConnection(Ssl::ConnectionInfoConstSharedPtr ssl) : ssl_(std::move(ssl)) {}

  Ssl::ConnectionInfoConstSharedPtr ssl() const override { return ssl_; }

private:
  const Ssl::ConnectionInfoConstSharedPtr ssl_;
};

std::string appName(int64_t app) { return absl::StrCat("app-", app); }

// Each app contributes an exact entry for its legacy identity and a prefix entry for its
// namespace-scoped identity, in app order.
envoy::config::rbac::v3::Principal makePrincipals(int64_t apps) {
  envoy::config::rbac::v3::Principal principal;
  auto* ids = principal.mutable_or_ids();
  for (int64_t app = 0; app < apps; ++app) {
    ids->add_ids()->mutable_authenticated()->mutable_principal_name()->set_exact(
        absl::StrCat(TrustDomain, "/", appName(app)));
    ids->add_ids()->mutable_authenticated()->mutable_principal_name()->set_prefix(
        absl::StrCat(TrustDomain, "/ns/", appName(app), "/"));
  }
  return principal;
}

enum class Position { First, Middle, Last, None };
enum class CertShape { Istio, Legacy };

int64_t callerApp(int64_t apps, Position position) {
  switch (position) {
  case Position::First:
    return 0;
  case Position::Middle:
    return apps / 2;
  case Position::Last:
    return apps - 1;
  case Position::None:
    return apps;
  }
  return apps;
}

Ssl::ConnectionInfoConstSharedPtr makeCert(int64_t app, CertShape shape) {
  if (shape == CertShape::Istio) {
    return std::make_shared<FakeSslConnectionInfo>(
        std::vector<std::string>{
            absl::StrCat(TrustDomain, "/ns/", appName(app), "/sa/", appName(app))},
        "");
  }
  return std::make_shared<FakeSslConnectionInfo>(
      std::vector<std::string>{absl::StrCat(TrustDomain, "/", appName(app))},
      absl::StrCat("CN=", appName(app)));
}

// Args: principal count, caller position, certificate shape.
void bmAuthenticatedOrList(::benchmark::State& state) {
  const int64_t apps = state.range(0) / 2;
  const auto position = static_cast<Position>(state.range(1));
  const auto shape = static_cast<CertShape>(state.range(2));

  testing::NiceMock<Server::Configuration::MockServerFactoryContext> factory_context;
  const envoy::config::rbac::v3::Principal principal = makePrincipals(apps);

  const uint64_t allocated_before = Memory::Stats::totalCurrentlyAllocated();
  const MatcherConstPtr matcher = Matcher::create(principal, factory_context);
  const uint64_t allocated_after = Memory::Stats::totalCurrentlyAllocated();

  const FakeConnection connection(makeCert(callerApp(apps, position), shape));
  const Http::TestRequestHeaderMapImpl headers;
  const testing::NiceMock<StreamInfo::MockStreamInfo> info;

  const bool expected = position != Position::None;
  if (matcher->matches(connection, headers, info) != expected) {
    state.SkipWithError("unexpected match result");
    return;
  }

  for (auto _ : state) { // NOLINT
    ::benchmark::DoNotOptimize(matcher->matches(connection, headers, info));
  }

  state.counters["matcher_bytes"] = static_cast<double>(allocated_after - allocated_before);
}

void principalIndexArgs(::benchmark::internal::Benchmark* b) {
  for (int64_t principals : {10, 100, 1000, 2500, 10000}) {
    for (int64_t position = 0; position <= static_cast<int64_t>(Position::None); ++position) {
      for (int64_t shape = 0; shape <= static_cast<int64_t>(CertShape::Legacy); ++shape) {
        b->Args({principals, position, shape});
      }
    }
  }
  b->ArgNames({"principals", "position", "cert"});
}

BENCHMARK(bmAuthenticatedOrList)->Apply(principalIndexArgs);

} // namespace
} // namespace RBAC
} // namespace Common
} // namespace Filters
} // namespace Extensions
} // namespace Envoy
