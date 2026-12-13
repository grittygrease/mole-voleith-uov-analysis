#ifndef MINI_GTEST_SHIM_H
#define MINI_GTEST_SHIM_H

#include <cstdlib>
#include <exception>
#include <iostream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace mini_gtest {

struct TestAbort : std::exception {};

struct TestEntry {
    const char* suite;
    const char* name;
    void (*fn)();
};

inline std::vector<TestEntry>& registry() {
    static std::vector<TestEntry> r;
    return r;
}

inline std::vector<std::string>& trace_stack() {
    static std::vector<std::string> s;
    return s;
}

inline int& current_test_failures() {
    static int f = 0;
    return f;
}

struct ScopedTraceGuard {
    explicit ScopedTraceGuard(std::string msg) { trace_stack().push_back(std::move(msg)); }
    ~ScopedTraceGuard() {
        if (!trace_stack().empty()) trace_stack().pop_back();
    }
};

struct FailureStream {
    bool active;
    bool fatal;
    std::ostringstream oss;

    FailureStream(bool act, bool fat, const char* file, int line, const char* expr)
        : active(act), fatal(fat) {
        if (active) {
            oss << file << ":" << line << ": Failure: " << expr;
            if (!trace_stack().empty()) {
                oss << " [trace: " << trace_stack().back() << "]";
            }
        }
    }

    template <typename T> FailureStream& operator<<(const T& v) {
        if (active) oss << v;
        return *this;
    }

    ~FailureStream() noexcept(false) {
        if (active) {
            ++current_test_failures();
            std::cerr << oss.str() << "\n";
            if (fatal && std::uncaught_exceptions() == 0) {
                throw TestAbort{};
            }
        }
    }
};

struct Registrar {
    Registrar(const char* suite, const char* name, void (*fn)()) {
        registry().push_back({suite, name, fn});
    }
};

} // namespace mini_gtest

#define MINI_GTEST_CAT2(a, b) a##b
#define MINI_GTEST_CAT(a, b) MINI_GTEST_CAT2(a, b)

#define SCOPED_TRACE(msg)                                                                          \
    ::mini_gtest::ScopedTraceGuard MINI_GTEST_CAT(_mini_gtest_trace_, __LINE__)((msg))

#define MINI_GTEST_CHECK(cond, fatal, expr_str)                                                    \
    ::mini_gtest::FailureStream(!(cond), (fatal), __FILE__, __LINE__, (expr_str))

#define EXPECT_TRUE(cond) MINI_GTEST_CHECK(bool(cond), false, "EXPECT_TRUE(" #cond ")")
#define EXPECT_FALSE(cond) MINI_GTEST_CHECK(!bool(cond), false, "EXPECT_FALSE(" #cond ")")
#define ASSERT_TRUE(cond) MINI_GTEST_CHECK(bool(cond), true, "ASSERT_TRUE(" #cond ")")
#define ASSERT_FALSE(cond) MINI_GTEST_CHECK(!bool(cond), true, "ASSERT_FALSE(" #cond ")")

#define EXPECT_EQ(a, b) MINI_GTEST_CHECK(((a) == (b)), false, "EXPECT_EQ(" #a ", " #b ")")
#define EXPECT_NE(a, b) MINI_GTEST_CHECK(((a) != (b)), false, "EXPECT_NE(" #a ", " #b ")")
#define EXPECT_LT(a, b) MINI_GTEST_CHECK(((a) < (b)), false, "EXPECT_LT(" #a ", " #b ")")
#define EXPECT_LE(a, b) MINI_GTEST_CHECK(((a) <= (b)), false, "EXPECT_LE(" #a ", " #b ")")
#define EXPECT_GT(a, b) MINI_GTEST_CHECK(((a) > (b)), false, "EXPECT_GT(" #a ", " #b ")")
#define EXPECT_GE(a, b) MINI_GTEST_CHECK(((a) >= (b)), false, "EXPECT_GE(" #a ", " #b ")")

#define ASSERT_EQ(a, b) MINI_GTEST_CHECK(((a) == (b)), true, "ASSERT_EQ(" #a ", " #b ")")
#define ASSERT_NE(a, b) MINI_GTEST_CHECK(((a) != (b)), true, "ASSERT_NE(" #a ", " #b ")")
#define ASSERT_LT(a, b) MINI_GTEST_CHECK(((a) < (b)), true, "ASSERT_LT(" #a ", " #b ")")
#define ASSERT_LE(a, b) MINI_GTEST_CHECK(((a) <= (b)), true, "ASSERT_LE(" #a ", " #b ")")
#define ASSERT_GT(a, b) MINI_GTEST_CHECK(((a) > (b)), true, "ASSERT_GT(" #a ", " #b ")")
#define ASSERT_GE(a, b) MINI_GTEST_CHECK(((a) >= (b)), true, "ASSERT_GE(" #a ", " #b ")")

#define EXPECT_THROW(stmt, exc_type)                                                               \
    do {                                                                                           \
        bool _caught = false;                                                                      \
        try {                                                                                      \
            stmt;                                                                                  \
        } catch (const exc_type&) {                                                                \
            _caught = true;                                                                        \
        } catch (...) {                                                                            \
        }                                                                                          \
        MINI_GTEST_CHECK(_caught, false, "EXPECT_THROW(" #stmt ", " #exc_type ")");                \
    } while (false)

#define EXPECT_NO_THROW(stmt)                                                                      \
    do {                                                                                           \
        bool _ok = true;                                                                           \
        try {                                                                                      \
            stmt;                                                                                  \
        } catch (...) {                                                                            \
            _ok = false;                                                                           \
        }                                                                                          \
        MINI_GTEST_CHECK(_ok, false, "EXPECT_NO_THROW(" #stmt ")");                                \
    } while (false)

#define TEST(suite, name)                                                                          \
    static void MINI_GTEST_CAT(mini_gtest_fn_, MINI_GTEST_CAT(suite, MINI_GTEST_CAT(_, name)))();  \
    static ::mini_gtest::Registrar                                                                 \
        MINI_GTEST_CAT(mini_gtest_reg_, MINI_GTEST_CAT(suite, MINI_GTEST_CAT(_, name)))(           \
            #suite, #name,                                                                         \
            &MINI_GTEST_CAT(mini_gtest_fn_, MINI_GTEST_CAT(suite, MINI_GTEST_CAT(_, name))));      \
    static void MINI_GTEST_CAT(mini_gtest_fn_, MINI_GTEST_CAT(suite, MINI_GTEST_CAT(_, name)))()

#ifndef MINI_GTEST_NO_MAIN
int main(int argc, char** argv) {
    std::string filter;
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg.rfind("--filter=", 0) == 0) filter = arg.substr(9);
    }
    int passed = 0;
    int failed = 0;
    for (const auto& t : ::mini_gtest::registry()) {
        std::string full = std::string(t.suite) + "." + t.name;
        if (!filter.empty() && full.find(filter) == std::string::npos) continue;
        ::mini_gtest::current_test_failures() = 0;
        ::mini_gtest::trace_stack().clear();
        try {
            t.fn();
        } catch (const ::mini_gtest::TestAbort&) {
        } catch (const std::exception& e) {
            ++::mini_gtest::current_test_failures();
            std::cerr << full << ": uncaught exception: " << e.what() << "\n";
        } catch (...) {
            ++::mini_gtest::current_test_failures();
            std::cerr << full << ": uncaught unknown exception\n";
        }
        if (::mini_gtest::current_test_failures() == 0) {
            ++passed;
        } else {
            ++failed;
            std::cerr << "[  FAILED  ] " << full << "\n";
        }
    }
    std::cout << "[  SUMMARY ] passed=" << passed << " failed=" << failed << "\n";
    return failed == 0 ? 0 : 1;
}
#endif

#endif // MINI_GTEST_SHIM_H
