#include <bits/stdc++.h>
using namespace std;

/*
  DFA-style SQLi detector using Aho-Corasick (trie + failure links).
  Detects the following patterns (case-insensitive, whitespace normalized):
    1) "OR 1=1"
    2) "DROP TABLE"
    3) "UNION SELECT"
    4) comment injection: "--" or "#"

  Normalization:
    - Convert to uppercase
    - Replace any run of whitespace (spaces, tabs, newlines) with a single space
    - Trim leading/trailing spaces

  Usage:
    Run program and input a full payload line. Program prints alert or OK.
*/

struct AhoCorasick
{
    struct Node
    {
        unordered_map<char, int> next;
        int link = -1;
        vector<int> out; // pattern indices ending here
    };

    vector<Node> trie;
    AhoCorasick() { trie.emplace_back(); } // root

    // add pattern (already normalized)
    void add_pattern(const string &pat, int pat_id)
    {
        int v = 0;
        for (char ch : pat)
        {
            if (!trie[v].next.count(ch))
            {
                trie[v].next[ch] = trie.size();
                trie.emplace_back();
            }
            v = trie[v].next[ch];
        }
        trie[v].out.push_back(pat_id);
    }

    void build()
    {
        queue<int> q;
        trie[0].link = 0;

        // initialize direct children of root
        for (auto &p : trie[0].next)
        {
            int to = p.second;
            trie[to].link = 0;
            q.push(to);
        }

        while (!q.empty())
        {
            int v = q.front();
            q.pop();
            for (auto &p : trie[v].next)
            {
                char ch = p.first;
                int to = p.second;

                int j = trie[v].link;
                while (j != 0 && !trie[j].next.count(ch))
                    j = trie[j].link;
                if (trie[j].next.count(ch))
                    trie[to].link = trie[j].next[ch];
                else
                    trie[to].link = 0;

                // merge outputs
                for (int pid : trie[trie[to].link].out)
                    trie[to].out.push_back(pid);

                q.push(to);
            }
        }
    }

    // run on text and return matched pattern indices (unique)
    vector<int> search(const string &text)
    {
        vector<int> matches;
        int v = 0;
        for (char ch : text)
        {
            // follow transitions; if absent, follow failure links
            while (v != 0 && !trie[v].next.count(ch))
                v = trie[v].link;
            if (trie[v].next.count(ch))
                v = trie[v].next[ch];
            else
                v = 0;

            for (int pid : trie[v].out)
                matches.push_back(pid);
        }
        // unique
        sort(matches.begin(), matches.end());
        matches.erase(unique(matches.begin(), matches.end()), matches.end());
        return matches;
    }
};

// Normalize payload: uppercase and collapse whitespace to single spaces
string normalize_payload(const string &s)
{
    string tmp;
    tmp.reserve(s.size());
    bool in_space = false;
    for (char c : s)
    {
        if (isspace((unsigned char)c))
        {
            if (!in_space)
            {
                tmp.push_back(' ');
                in_space = true;
            }
        }
        else
        {
            tmp.push_back(toupper((unsigned char)c));
            in_space = false;
        }
    }
    // trim leading/trailing space
    if (!tmp.empty() && tmp.front() == ' ')
        tmp.erase(tmp.begin());
    if (!tmp.empty() && tmp.back() == ' ')
        tmp.pop_back();
    return tmp;
}

int main()
{
    cout << "=== Enter SQL Patterns ===\n";
    ios::sync_with_stdio(false);
    cin.tie(nullptr);

    // Define patterns (normalized form)
    // We will normalize the input payload and patterns the same way.
    vector<string> raw_patterns = {
        "OR 1=1",
        "OR '1'='1'",
        "OR TRUE",
        "DROP TABLE",
        "UNION SELECT",
        "UNION ALL SELECT",
        "--",
        "#",
        "/*",
        "*/",
        "admin' --",
        "' OR '1'='1'",
        "; DROP DATABASE",
        "; EXEC",
        "LOAD_FILE",
        "INFORMATION_SCHEMA"};

    vector<string> patterns;
    for (auto &p : raw_patterns)
    {
        // patterns are already in readable uppercase form; ensure normalization consistent
        string norm = normalize_payload(p);
        patterns.push_back(norm);
    }

    // Build Aho-Corasick automaton
    AhoCorasick ac;
    for (int i = 0; i < (int)patterns.size(); ++i)
    {
        ac.add_pattern(patterns[i], i);
    }
    ac.build();

    cout << "=== DFA-style SQLi detector (Aho-Corasick) ===\n";
    cout << "Enter a payload line (empty line to exit):\n";

    string line;
    while (true)
    {
        cout << "\nPayload> ";

        if (!std::getline(cin, line))
            break;
        if (line.size() == 0)
            break; // exit on empty

        string norm = normalize_payload(line);

        // Run automaton
        vector<int> matches = ac.search(norm);

        if (matches.empty())
        {
            cout << "[OK] Clean payload. No SQL injection signatures detected.\n";
        }
        else
        {
            // pick human-friendly labels; if comment matched, use comment label
            bool alerted = false;
            for (int pid : matches)
            {
                switch (pid)
                {
                case 0:
                    cout << "[ALERT] SQL Injection: OR 1=1\n";
                    break;
                case 1:
                    cout << "[ALERT] SQL Injection: OR '1'='1'\n";
                    break;
                case 2:
                    cout << "[ALERT] SQL Injection: OR TRUE\n";
                    break;
                case 3:
                    cout << "[ALERT] SQL Injection: DROP TABLE\n";
                    break;
                case 4:
                    cout << "[ALERT] SQL Injection: UNION SELECT\n";
                    break;
                case 5:
                    cout << "[ALERT] SQL Injection: UNION ALL SELECT\n";
                    break;
                case 6:
                case 7:
                case 8:
                case 9:
                    cout << "[ALERT] Comment Injection Attempt\n";
                    break;
                case 10:
                    cout << "[ALERT] Login Bypass: admin' --\n";
                    break;
                case 11:
                    cout << "[ALERT] SQL Injection: ' OR '1'='1'\n";
                    break;
                case 12:
                    cout << "[ALERT] SQL Injection: DROP DATABASE\n";
                    break;
                case 13:
                    cout << "[ALERT] Command Injection: EXEC\n";
                    break;
                case 14:
                    cout << "[ALERT] File Read Attempt: LOAD_FILE\n";
                    break;
                case 15:
                    cout << "[ALERT] Schema Enumeration: INFORMATION_SCHEMA\n";
                    break;
                }
                alerted = true;
            }
            if (!alerted)
                cout << "[ALERT] Malicious pattern found.\n";
        }

        // Example: show normalized text (optional debugging)
        // cout << "DEBUG: normalized payload: " << norm << "\n";
    }

    cout << "Exiting.\n";
    return 0;
}
