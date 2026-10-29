

user_intent_json = [
    {"template_id": 0, 
    "intent": "Return a ranked list of the 10 packages associated with the highest number of vulnerabilities. This is a ranking query, not a query that returns the total number of vulnerable packages"
    },
    {"template_id": 1,
    "intent":"Return one numeric value: the total number of distinct packages that have at least one associated vulnerability"
    },
    {"template_id": 2,
    "intent":" Return vulnerabilities affecting a specific version of a specified package. Requires both the package name and its version"
    }

    
]

templates = [
    {"template_id": 0,
     "content": {
        "cypher_query": """
            MATCH (vuln:Vulnerability)-[:AFFECTS]->(p:Package)
            return p.name, count(vuln) as countVuln
            order by countVuln desc
            LIMIT 10
            """,
        "parameters": {},
        "nodes_used":[
            "Package","Vulnerability"
        ],
        "intent": "Return a ranked list of the 10 packages associated with the highest number of vulnerabilities. This is a ranking query, not a query that returns the total number of vulnerable packages"
        }
    },
    {"template_id": 1,
     "content": {
        "cypher_query": """
            MATCH (v:Vulnerability)-[:AFFECTS]->(p:Package)
            return count(distinct p) as vulnerablePackages
        """,
        "parameters": {},
        "nodes_used":[
            "Package","Vulnerability"
        ],
        "intent":"Return one numeric value: the total number of distinct packages that have at least one associated vulnerability"
     }
    },
    {"template_id": 2,
     "content": {
         "cypher_query": """
            MATCH (p:Package {name: $package})-[:HAS]->(ver:Version {string_version: $version})
            MATCH (v:Vulnerability)-[:AFFECTS_VERSION]->(ver)
            return v
            """,
    "parameters": {"package":True,"version":True},
    "nodes_used":[
                "Package","Vulnerability","Version"
            ],
    "intent":" Return vulnerabilities affecting a specific version of a specified package. Requires both the package name and its version"
     }
    }
]

questions = [
    {
        "id":1,
        "question":"What are the packages with the most vulnerabilities in PyPI?"
    },
    {
            "id":2,
            "question":"How many packages have vulnerabilities?"
    },
    {
        "id":3,
        "question":"Find the vulnerabilities for requests 2.3.1",
        "parameters": [{"package":"requests"}, {"version":"2.3.1"}],
    }
]