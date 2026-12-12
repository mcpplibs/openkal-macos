// openkal.secret on macOS (0.24.3, openkal 0.26.2): what the conformance suite
// does not observe because it is this system's. The item a put makes is the
// system tool's, under the names given (the tool itself reads it back); every
// kind of name and of secret crosses the tool's command and what it prints, byte
// for byte; a command longer than the tool reads whole is kal_err_no_space and
// changes nothing; and a locked default keychain is answered at once, before the
// tool could ask anyone.
//
// IT WRITES INTO THE KEYCHAINS OF THE USER IT RUNS AS, so it writes only where
// OPENKAL_CONFORMANCE_SECRET=1 says the store is the run's (a CI runner, a
// machine that exists for the run), as the conformance suite does; elsewhere the
// case is skipped. The locked keychain replaces the user's default keychain for a
// moment, and is made only where OPENKAL_MACOS_SECRET_SCRATCH=1 says that too is
// the run's.
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>
import openkal.types;
import openkal.env;
import openkal.secret;
import mcpplibs.mtest;

using namespace mcpplibs::mtest;

extern "C" char** environ;

namespace {

bool opted_in(const char* name) {
    const char* v = std::getenv(name);
    return v != nullptr && std::strcmp(v, "1") == 0;
}

struct ran { int status = -1; std::string out; };

// A program, by its absolute name, with `args'; what it printed and its status.
ran start(const std::vector<std::string>& args) {
    ran r;
    int out[2];
    if (::pipe(out) != 0) return r;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_adddup2(&fa, out[1], 1);
    posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addclose(&fa, out[0]);
    std::vector<char*> argv;
    for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
    argv.push_back(nullptr);
    pid_t pid = 0;
    const int e = ::posix_spawn(&pid, argv[0], &fa, nullptr, argv.data(), environ);
    posix_spawn_file_actions_destroy(&fa);
    ::close(out[1]);
    if (e == 0) {
        char buf[4096];
        for (;;) {
            const ssize_t n = ::read(out[0], buf, sizeof buf);
            if (n <= 0) break;
            r.out.append(buf, static_cast<std::size_t>(n));
        }
        int st = 0;
        ::waitpid(pid, &st, 0);
        r.status = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
    }
    ::close(out[0]);
    return r;
}

ran security(std::vector<std::string> args) {
    args.insert(args.begin(), "/usr/bin/security");
    return start(args);
}

// What `find-generic-password -w' prints for a secret: the bytes when every one
// is printable, else every byte in lower-case hexadecimal (keychain_find.c).
std::string printed_alone(const std::string& secret) {
    bool printable = true;
    for (unsigned char c : secret) printable = printable && c >= 0x20 && c <= 0x7e;
    if (printable) return secret + "\n";
    std::string hex;
    constexpr char digits[] = "0123456789abcdef";
    for (unsigned char c : secret) { hex += digits[c >> 4]; hex += digits[c & 15]; }
    return hex + "\n";
}

int put(kal_secret_store s, const std::string& service, const std::string& account, const std::string& secret) {
    return kal_secret_put(s, service.data(), service.size(), account.data(), account.size(), secret.data(),
                          secret.size());
}

// The secret under the pair, or the error as a negative number in `rc'.
std::string get(kal_secret_store s, const std::string& service, const std::string& account, kal_intptr& rc) {
    std::string buf(8192, '\0');
    rc = kal_secret_get(s, service.data(), service.size(), account.data(), account.size(), buf.data(), buf.size());
    buf.resize(rc > 0 ? static_cast<std::size_t>(rc) : 0);
    return buf;
}

long long ms_since(std::chrono::steady_clock::time_point t0) {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
}

}  // namespace

// The copy started with the scratch keychain as the default: it opens a store,
// has the keychain locked by the tool, and every operation is then answered at
// once with kal_err_again. Exit status 0 when all were; the step that was not
// otherwise.
child locked{"locked", [](std::vector<std::string> args) {
    if (args.size() != 1) return 90;
    kal_secret_store s{};
    if (kal_secret_open(&s) != kal_ok) return 91;   // the scratch keychain is unlocked here
    if (security({"lock-keychain", args[0]}).status != 0) return 92;
    const std::string service = "openkal-macos-test-locked", account = "acct";
    auto t0 = std::chrono::steady_clock::now();
    if (put(s, service, account, "x") != kal_err_again) return 93;
    kal_intptr rc = 0;
    get(s, service, account, rc);
    if (rc != -static_cast<kal_intptr>(kal_err_again)) return 94;
    if (kal_secret_remove(s, service.data(), service.size(), account.data(), account.size()) != kal_err_again)
        return 95;
    kal::secret::close(s);
    kal_secret_store t{};
    if (kal_secret_open(&t) != kal_err_again) return 96;
    // Four answers, none of them the tool's five-second bound.
    return ms_since(t0) < 2000 ? 0 : 97;
}};

UTest secret_store_test{"secret_store", [] {
    if (!opted_in("OPENKAL_CONFORMANCE_SECRET"))
        skip("writes into the user's keychains: set OPENKAL_CONFORMANCE_SECRET=1 where they are the run's");

    kal_secret_store s{};
    const int opened = kal_secret_open(&s);
    expect(eq(opened, static_cast<int>(kal_ok))) << "the user's keychain opens";
    if (opened != kal_ok) return;

    // Names made of what the tool's command escapes, quotes and reads apart.
    const std::string service = "openkal-macos-test \"quoted\" back\\slash 'single' \xc3\xa9";
    const std::string account = "acct " + std::to_string(::getpid()) + " \\\"";

    struct kind { const char* what; std::string secret; };
    const std::string binary("a\0b\nc\xff\\\"", 8);
    const kind kinds[] = {
        { "text with quotes, back-slashes, a tab, a carriage return and UTF-8",
          std::string("a \"b\" \\c\t\r d \xc3\xa9 'e'") },
        { "a quote alone", "\"" },
        { "a back-slash alone", "\\" },
        { "bytes with a zero, a line break and 0xff", binary },
        { "the empty secret", std::string() },
        { "KAL_SECRET_MIN_CAPACITY bytes of every value",
          [] { std::string b(kal::secret::min_capacity, '\0');
               for (std::size_t i = 0; i < b.size(); ++i) b[i] = static_cast<char>(i * 7 + 3);
               return b; }() },
        { "3000 bytes of text", std::string(3000, 'x') },
    };
    for (const kind& k : kinds) {
        expect(eq(put(s, service, account, k.secret), static_cast<int>(kal_ok))) << "put: " << k.what;
        kal_intptr rc = 0;
        const std::string back = get(s, service, account, rc);
        expect(rc == static_cast<kal_intptr>(k.secret.size()) && back == k.secret) << "get, whole: " << k.what;
        // The item is the tool's, under the names given: it reads it back itself.
        const ran alone = security({"find-generic-password", "-s", service, "-a", account, "-w"});
        expect(alone.status == 0 && alone.out == printed_alone(k.secret)) << "the tool reads it: " << k.what;
    }

    // Longer than the tool reads whole: refused, and the kept secret unchanged.
    const std::string too_long(3000, '\0');
    expect(eq(put(s, service, account, too_long), static_cast<int>(kal_err_no_space)))
        << "3000 bytes that must go as hexadecimal are kal_err_no_space";
    kal_intptr rc = 0;
    expect(get(s, service, account, rc) == std::string(3000, 'x')) << "the refused put changed nothing";

    // The counting shape: a small buffer learns the length.
    char four[4];
    expect(eq(kal_secret_get(s, service.data(), service.size(), account.data(), account.size(), four, sizeof four),
              static_cast<kal_intptr>(3000))) << "a buffer of four learns the length, 3000";
    expect(eq(kal_secret_get(s, service.data(), service.size(), account.data(), account.size(), nullptr, 0),
              static_cast<kal_intptr>(3000))) << "and so does a capacity of zero";

    expect(eq(kal_secret_remove(s, service.data(), service.size(), account.data(), account.size()),
              static_cast<int>(kal_ok))) << "the secret is removed";
    get(s, service, account, rc);
    expect(eq(rc, -static_cast<kal_intptr>(kal_err_not_found))) << "and is not found";
    expect(eq(kal_secret_remove(s, service.data(), service.size(), account.data(), account.size()),
              static_cast<int>(kal_err_not_found))) << "a second removal finds nothing";
    expect(eq(security({"find-generic-password", "-s", service, "-a", account}).status, 44))
        << "the tool finds no item either (errSecItemNotFound)";
    kal::secret::close(s);

    if (!opted_in("OPENKAL_MACOS_SECRET_SCRATCH")) return;

    // A locked default keychain, made for the run and put back as it was.
    const char* tmp = std::getenv("TMPDIR");
    const std::string path = std::string(tmp ? tmp : "/tmp") + "/okm-secret-" + std::to_string(::getpid()) + ".keychain-db";
    std::string previous = security({"default-keychain", "-d", "user"}).out;
    auto unquote = [](std::string t) {
        std::string r;
        for (char c : t) if (c != '"' && c != ' ' && c != '\n') r += c;
        return r;
    };
    previous = unquote(previous);
    std::vector<std::string> listed;
    {
        const std::string all = security({"list-keychains", "-d", "user"}).out;
        std::size_t at = 0;
        while (at < all.size()) {
            const std::size_t end = all.find('\n', at);
            const std::string line = unquote(all.substr(at, end == std::string::npos ? std::string::npos : end - at));
            if (!line.empty()) listed.push_back(line);
            if (end == std::string::npos) break;
            at = end + 1;
        }
    }
    expect(eq(security({"create-keychain", "-p", "scratch-password", path}).status, 0)) << "a scratch keychain is made";
    std::vector<std::string> list_args{"list-keychains", "-d", "user", "-s", path};
    list_args.insert(list_args.end(), listed.begin(), listed.end());
    security(list_args);
    expect(eq(security({"default-keychain", "-d", "user", "-s", path}).status, 0)) << "and made the default";

    // This program again, by the name the environment gives its image.
    std::vector<std::string> command = child_command("locked", std::vector<std::string>{path});
    char image[4096];
    const kal_intptr n = kal_env_image(image, sizeof image);
    if (n > 0 && static_cast<std::size_t>(n) < sizeof image) command[0].assign(image, static_cast<std::size_t>(n));
    const ran copy = start(command);
    expect(eq(copy.status, 0)) << "a locked keychain is kal_err_again at once, for every operation (step "
                               << copy.status << ")";

    security({"default-keychain", "-d", "user", "-s", previous});
    std::vector<std::string> restore{"list-keychains", "-d", "user", "-s"};
    restore.insert(restore.end(), listed.begin(), listed.end());
    security(restore);
    security({"delete-keychain", path});
}};
