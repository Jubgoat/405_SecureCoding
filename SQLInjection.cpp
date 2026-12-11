// SQLInjection.cpp
// CS 499 Capstone, Category Three (Databases): enhanced from the CS 405 artifact.
//
// Purpose:  Demonstrates SQL injection against an in-memory SQLite database and
//           three layers of defense.
//             1) run_query()               pattern filter + sqlite3_exec (defense in depth)
//             2) run_query_parameterized() prepared statement + bound input (primary defense)
//             3) hash_password()           Argon2id hashes via libsodium, no plain-text passwords
// Testing:  run_self_tests() checks the filter, the parameterized query, and password
//           verification, and main() returns non-zero if any check fails.
// Build:    needs SQLite3 and libsodium (for example: vcpkg install sqlite3 libsodium).
//
// Program execution begins and ends in main().

#include <algorithm>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include <regex>
#include <string>
#include <tuple>
#include <vector>

#include <sodium.h>
#include "sqlite3.h"

// ----------------------------------------------------------------------------
// Types and constants
// ----------------------------------------------------------------------------
typedef std::tuple<std::string, std::string, std::string> user_record;

static const std::string str_where = " where ";
static const int kInjectionVariants = 4;   // number of tautologies in run_query_injection()
static const int kInjectionRuns = 5;       // how many injected runs the demo performs
static const size_t kHashPreviewChars = 15; // how much of a stored hash dump_results() shows

// ----------------------------------------------------------------------------
// Helpers
// ----------------------------------------------------------------------------

// sqlite3_exec may leave the message pointer NULL, so never print it blindly.
// sqlite3_free(NULL) is a safe no-op.
static void report_sqlite_error(const std::string& context, char* error_message)
{
    std::cout << context << " ERROR = "
        << (error_message ? error_message : "unknown error") << std::endl;
    sqlite3_free(error_message);
}

// sqlite3_column_text returns NULL for SQL NULL values, so guard before building a string.
static std::string column_text(sqlite3_stmt* stmt, int column)
{
    const unsigned char* text = sqlite3_column_text(stmt, column);
    return std::string(text ? reinterpret_cast<const char*>(text) : "");
}

// Shows only the start of a stored password value so output never exposes a full hash.
// A short value cannot be an Argon2id hash, so it is shown as is to make plain-text storage obvious.
static std::string mask_password(const std::string& stored)
{
    if (stored.size() <= kHashPreviewChars + 1) return stored;
    return stored.substr(0, kHashPreviewChars) + "...";
}

// ----------------------------------------------------------------------------
// Password hashing (Argon2id through libsodium)
// ----------------------------------------------------------------------------
static bool hash_password(const std::string& password, std::string& out_hash)
{
    char hash[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(hash, password.c_str(), password.size(),
        crypto_pwhash_OPSLIMIT_INTERACTIVE,
        crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0)
    {   // returns non-zero when the memory limit cannot be allocated
        return false;
    }
    out_hash = hash;
    return true;
}

// ----------------------------------------------------------------------------
// sqlite3_exec callback
// ----------------------------------------------------------------------------
static int callback(void* possible_vector, int argc, char** argv, char** azColName)
{
    if (possible_vector == NULL)
    {   // no vector passed in, so just display the results
        for (int i = 0; i < argc; i++)
        {
            std::cout << azColName[i] << " = " << (argv[i] ? argv[i] : "NULL") << std::endl;
        }
        std::cout << std::endl;
        return 0;
    }

    // Defensive check: the record needs three columns before argv[0..2] is read.
    if (argc < 3)
    {
        std::cout << "Unexpected column count in query result: " << argc << std::endl;
        return 1;  // non-zero aborts sqlite3_exec with SQLITE_ABORT
    }

    std::vector<user_record>* rows = static_cast<std::vector<user_record>*>(possible_vector);

    // Building a std::string from a NULL char* is undefined behavior, so substitute "".
    rows->push_back(std::make_tuple(
        std::string(argv[0] ? argv[0] : ""),
        std::string(argv[1] ? argv[1] : ""),
        std::string(argv[2] ? argv[2] : "")));
    return 0;
}

// ----------------------------------------------------------------------------
// Database setup
// ----------------------------------------------------------------------------

// Inserts one user with a prepared statement. The password is hashed first, so
// plain text never reaches the database.
static bool insert_user(sqlite3* db, int id, const std::string& name, const std::string& password)
{
    std::string password_hash;
    if (!hash_password(password, password_hash))
    {
        std::cout << "Failed to hash password for user " << name << std::endl;
        return false;
    }

    static const char* kSql = "INSERT INTO USERS (ID, NAME, PASSWORD) VALUES (?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;

    if (sqlite3_prepare_v2(db, kSql, -1, &stmt, nullptr) != SQLITE_OK)
    {
        std::cout << "Failed to prepare insert. ERROR = " << sqlite3_errmsg(db) << std::endl;
        return false;
    }

    bool ok = sqlite3_bind_int(stmt, 1, id) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 2, name.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_bind_text(stmt, 3, password_hash.c_str(), -1, SQLITE_TRANSIENT) == SQLITE_OK &&
        sqlite3_step(stmt) == SQLITE_DONE;

    if (!ok)
    {
        std::cout << "Failed to insert user " << name << ". ERROR = " << sqlite3_errmsg(db) << std::endl;
    }

    sqlite3_finalize(stmt);
    return ok;
}

bool initialize_database(sqlite3* db)
{
    char* error_message = NULL;
    std::string sql = "CREATE TABLE USERS(" \
        "ID INT PRIMARY KEY     NOT NULL," \
        "NAME           TEXT    NOT NULL," \
        "PASSWORD       TEXT    NOT NULL);";

    if (sqlite3_exec(db, sql.c_str(), callback, NULL, &error_message) != SQLITE_OK)
    {
        report_sqlite_error("Failed to create USERS table.", error_message);
        return false;
    }
    std::cout << "USERS table created." << std::endl;

    // insert some dummy data (passwords are hashed inside insert_user)
    if (!insert_user(db, 1, "Fred", "Flinstone") ||
        !insert_user(db, 2, "Barney", "Rubble") ||
        !insert_user(db, 3, "Wilma", "Flinstone") ||
        !insert_user(db, 4, "Betty", "Rubble"))
    {
        std::cout << "Data failed to insert to USERS table." << std::endl;
        return false;
    }

    return true;
}

// ----------------------------------------------------------------------------
// Layer 1: pattern-based detection (blacklist, defense in depth only)
// ----------------------------------------------------------------------------
static bool is_suspected_sql_injection(const std::string& sql)
{
    // Each pattern targets one injection technique. Patterns are compiled once.
    static const std::vector<std::regex> injection_patterns = {
        // Tautology: OR 1=1, OR 'a'='a', OR "a"="a", OR (1=1). The \1 back-reference
        // requires both sides of the = to match, which is what makes it always true.
        std::regex(R"re(\bor\b\s*\(?\s*(\d+|'[^']*'|"[^"]*")\s*=\s*\1)re",
                   std::regex::icase),
                   // Stacked statement: a semicolon followed by more SQL, such as ; DROP TABLE.
                   std::regex(R"re(;\s*\S)re", std::regex::icase),
                   // Comment markers, used to cut off the rest of the original query.
                   std::regex(R"re(--|/\*)re"),
                   // UNION-based injection, used to read other tables.
                   std::regex(R"re(\bunion\b\s+(all\s+)?\bselect\b)re", std::regex::icase)
    };

    for (const auto& pattern : injection_patterns)
    {
        if (std::regex_search(sql, pattern))
        {
            return true;
        }
    }
    return false;
}

// Every raw-SQL query passes through this single choke point, so callers such
// as run_query_injection() cannot bypass the filter.
bool run_query(sqlite3* db, const std::string& sql, std::vector<user_record>& records)
{
    records.clear();

    if (is_suspected_sql_injection(sql))
    {
        std::cout << "SUSPECTED SQL INJECTION DETECTED. Query rejected. SQL = " << sql << std::endl;
        return false;
    }

    char* error_message = NULL;
    if (sqlite3_exec(db, sql.c_str(), callback, &records, &error_message) != SQLITE_OK)
    {
        report_sqlite_error("Data failed to be queried from USERS table.", error_message);
        return false;
    }

    return true;
}

// ----------------------------------------------------------------------------
// Layer 2: parameterized query (primary defense)
// User input is bound as data and is never parsed as SQL, so tautologies,
// comments, and stacked statements have no effect.
// ----------------------------------------------------------------------------
bool run_query_parameterized(sqlite3* db, const std::string& name, std::vector<user_record>& records)
{
    records.clear();

    static const char* kSql = "SELECT ID, NAME, PASSWORD FROM USERS WHERE NAME = ?;";
    sqlite3_stmt* stmt = nullptr;

    if (sqlite3_prepare_v2(db, kSql, -1, &stmt, nullptr) != SQLITE_OK)
    {
        std::cout << "Failed to prepare statement. ERROR = " << sqlite3_errmsg(db) << std::endl;
        return false;
    }

    if (sqlite3_bind_text(stmt, 1, name.c_str(), -1, SQLITE_TRANSIENT) != SQLITE_OK)
    {
        std::cout << "Failed to bind parameter. ERROR = " << sqlite3_errmsg(db) << std::endl;
        sqlite3_finalize(stmt);
        return false;
    }

    int step_result = sqlite3_step(stmt);
    while (step_result == SQLITE_ROW)
    {
        records.push_back(std::make_tuple(
            column_text(stmt, 0), column_text(stmt, 1), column_text(stmt, 2)));
        step_result = sqlite3_step(stmt);
    }

    sqlite3_finalize(stmt);

    if (step_result != SQLITE_DONE)
    {
        std::cout << "Failed to execute statement. ERROR = " << sqlite3_errmsg(db) << std::endl;
        return false;
    }

    return true;
}

// Checks a login attempt. The lookup is parameterized, and the password is checked
// against the stored Argon2id hash. Any failure returns false, so errors never grant access.
bool verify_password(sqlite3* db, const std::string& name, const std::string& password)
{
    std::vector<user_record> records;
    if (!run_query_parameterized(db, name, records) || records.size() != 1)
    {   // unknown user, or a name that is not unique
        return false;
    }

    const std::string& stored_hash = std::get<2>(records[0]);
    return crypto_pwhash_str_verify(stored_hash.c_str(), password.c_str(), password.size()) == 0;
}

// ----------------------------------------------------------------------------
// Attack simulation: appends a random tautology to a query that has a WHERE clause
// ----------------------------------------------------------------------------
bool run_query_injection(sqlite3* db, const std::string& sql, std::vector<user_record>& records)
{
    std::string injectedSQL(sql);
    std::string localCopy(sql);

    // we work on the local copy because of the const
    std::transform(localCopy.begin(), localCopy.end(), localCopy.begin(), ::tolower);

    // find() returns npos when the text is absent. The original find_last_of(...) >= 0
    // compared an unsigned value to zero, which is always true, so it never filtered anything.
    if (localCopy.find(str_where) != std::string::npos)
    {   // this sql has a where clause
        if (!localCopy.empty() && localCopy.back() == ';')
        {   // smart SQL developer terminated with a semicolon - we can fix that!
            injectedSQL.pop_back();
        }

        switch (rand() % kInjectionVariants)
        {
        case 1:
            injectedSQL.append(" or 2=2;");
            break;
        case 2:
            injectedSQL.append(" or 'hi'='hi';");
            break;
        case 3:
            injectedSQL.append(" or 'hack'='hack';");
            break;
        case 0:
        default:
            injectedSQL.append(" or 1=1;");
            break;
        }
    }

    return run_query(db, injectedSQL, records);
}

// ----------------------------------------------------------------------------
// Output
// ----------------------------------------------------------------------------
void dump_results(const std::string& sql, const std::vector<user_record>& records)
{
    std::cout << std::endl << "SQL: " << sql << " ==> " << records.size() << " records found." << std::endl;

    for (const auto& record : records)  // const reference avoids copying each tuple
    {
        std::cout << "User: " << std::get<1>(record)
            << " [UID=" << std::get<0>(record)
            << " PWD=" << mask_password(std::get<2>(record)) << "]" << std::endl;
    }
}

// ----------------------------------------------------------------------------
// Demo driver
// ----------------------------------------------------------------------------
void run_queries(sqlite3* db)
{
    std::vector<user_record> records;

    // query all
    std::string sql = "SELECT * from USERS";
    if (!run_query(db, sql, records)) return;
    dump_results(sql, records);

    //  query 1
    sql = "SELECT ID, NAME, PASSWORD FROM USERS WHERE NAME='Fred'";
    if (!run_query(db, sql, records)) return;
    dump_results(sql, records);

    //  run query 1 with injection 5 times (each attempt should be rejected by the filter)
    for (int i = 0; i < kInjectionRuns; ++i)
    {
        if (!run_query_injection(db, sql, records)) continue;
        dump_results(sql, records);
    }

    // Parameterized version of query 1, with a normal value and a hostile value.
    // The hostile value is treated as a literal name, so it matches nothing.
    const std::string label = "SELECT ID, NAME, PASSWORD FROM USERS WHERE NAME = ? [bound: ";
    const std::string inputs[] = { "Fred", "Fred' or 1=1 --" };
    for (const auto& input : inputs)
    {
        if (!run_query_parameterized(db, input, records)) continue;
        dump_results(label + input + "]", records);
    }

    // Login checks against the stored hashes.
    std::cout << std::endl;
    std::cout << "Login Fred / Flinstone:          " << (verify_password(db, "Fred", "Flinstone") ? "accepted" : "rejected") << std::endl;
    std::cout << "Login Fred / wrong password:     " << (verify_password(db, "Fred", "Rubble") ? "accepted" : "rejected") << std::endl;
    std::cout << "Login with injected user name:   " << (verify_password(db, "Fred' or 1=1 --", "x") ? "accepted" : "rejected") << std::endl;
}

// ----------------------------------------------------------------------------
// Self tests. Returns the number of failed checks.
// ----------------------------------------------------------------------------
static int g_test_failures = 0;

static void expect(bool condition, const std::string& description)
{
    std::cout << (condition ? "  PASS: " : "  FAIL: ") << description << std::endl;
    if (!condition) ++g_test_failures;
}

int run_self_tests(sqlite3* db)
{
    std::cout << std::endl << "Self tests" << std::endl;
    g_test_failures = 0;

    // Filter: normal queries pass, each attack technique is flagged.
    expect(!is_suspected_sql_injection("SELECT * from USERS"), "filter allows a plain SELECT");
    expect(!is_suspected_sql_injection("SELECT ID, NAME, PASSWORD FROM USERS WHERE NAME='Fred'"),
        "filter allows a normal WHERE clause");
    expect(is_suspected_sql_injection("SELECT * FROM USERS WHERE NAME='Fred' or 1=1;"), "filter flags numeric tautology");
    expect(is_suspected_sql_injection("SELECT * FROM USERS WHERE NAME='Fred' or 'hi'='hi';"), "filter flags string tautology");
    expect(is_suspected_sql_injection("SELECT * FROM USERS WHERE NAME='Fred' OR(2=2)"), "filter flags parenthesized tautology");
    expect(is_suspected_sql_injection("SELECT * FROM USERS; DROP TABLE USERS"), "filter flags stacked statement");
    expect(is_suspected_sql_injection("SELECT * FROM USERS WHERE NAME='Fred' --"), "filter flags comment");
    expect(is_suspected_sql_injection("SELECT NAME FROM USERS UNION SELECT PASSWORD FROM USERS"), "filter flags UNION SELECT");

    // Parameterized query: hostile input is data, not SQL.
    std::vector<user_record> records;
    expect(run_query_parameterized(db, "Fred", records) && records.size() == 1, "parameterized query finds Fred once");
    expect(run_query_parameterized(db, "Fred' or 1=1 --", records) && records.empty(), "parameterized query returns nothing for injected input");

    // Password storage and verification.
    expect(run_query_parameterized(db, "Fred", records) && records.size() == 1 &&
        std::get<2>(records[0]).compare(0, 9, "$argon2id") == 0 &&
        std::get<2>(records[0]) != "Flinstone", "stored password is an Argon2id hash, not plain text");
    expect(verify_password(db, "Fred", "Flinstone"), "correct password is accepted");
    expect(!verify_password(db, "Fred", "wrong"), "wrong password is rejected");
    expect(!verify_password(db, "Nobody", "Flinstone"), "unknown user is rejected");
    expect(!verify_password(db, "Fred' or 1=1 --", "x"), "injected user name is rejected");

    std::cout << (g_test_failures == 0 ? "All self tests passed." : "Some self tests failed.") << std::endl;
    return g_test_failures;
}

// ----------------------------------------------------------------------------
// Entry point
// ----------------------------------------------------------------------------
int main()
{
    // initialize random seed:
    srand(static_cast<unsigned int>(time(nullptr)));

    int return_code = 0;
    std::cout << "SQL Injection Example" << std::endl;

    // libsodium must be initialized before any hashing call. Returns -1 on failure.
    if (sodium_init() < 0)
    {
        std::cout << "Failed to initialize libsodium. Terminating." << std::endl;
        return -1;
    }

    // the database handle
    sqlite3* db = NULL;

    // open the database connection
    int result = sqlite3_open(":memory:", &db);

    if (result != SQLITE_OK)
    {
        std::cout << "Failed to connect to the database and terminating. ERROR=" << sqlite3_errmsg(db) << std::endl;
        sqlite3_close(db);  // a handle is allocated even when open fails
        return -1;
    }

    std::cout << "Connected to the database." << std::endl;

    // initialize our database
    if (!initialize_database(db))
    {
        std::cout << "Database Initialization Failed. Terminating." << std::endl;
        return_code = -1;
    }
    else
    {
        run_queries(db);
        if (run_self_tests(db) != 0)
        {
            return_code = 1;
        }
    }

    // close the connection if opened
    if (db != NULL)
    {
        sqlite3_close(db);
    }

    return return_code;
}