
questions = [
    {"id": 1, 
     "question":"Does package {P} have version {V}?",
     "question_type":"TF",
     "parameters":["package","version"],
    },
    {"id": 4, 
    "question":"What is the total number of version for Package {P}",
    "question_type":"OE",
    "parameters":["package"],
    "expected_answer_template": "The total number of versions is {answer}"
    },
    {"id": 5, 
        "question":"What are the packages with most versions?",
        "question_type":"OE",
        "parameters":None,
        "expected_answer_template": "Packages with most versions are {answer}"
    },
    {"id": 6,
        "question": "Which of the following is a version of package {P}?",
        "question_type": "MC",
        "parameters": ["package"],
        "multi_choice_query": "MATCH (v:Version) WHERE NOT v.string_version IN $exclude WITH DISTINCT v.string_version AS version SKIP $offset LIMIT 20 RETURN collect(version) AS answer"
    }
]


questions_related_queries = [
    {"id": 1, 
    "query": "OPTIONAL MATCH (p:Package {name:$P})-[:HAS]->(v:Version {string_version:$V}) RETURN v IS NOT NULL AS answer"},
    {"id": 4, 
    "query": "MATCH (p:Package {name:$P})-[:HAS]->(v:Version) RETURN count(v) as answer",
    },
    {"id": 5, 
     "query":"MATCH (p:Package)-[:HAS]->(v:Version) WITH p.name AS package, count(DISTINCT v) AS total ORDER BY total DESC LIMIT 10 RETURN collect(package) AS answer",
    },
    {
    "id":6,
    "query": "MATCH (p:Package {name:$P})-[:HAS]->(v:Version) RETURN collect(v.string_version) AS answer"
    }
]

question_intents = [
    {
        "id": 1,
        "purpose": "Verify whether a specified version exists for a given package."
    },
    {
        "id": 4,
        "purpose": "Retrieve the total number of versions available for a specified package."
    },
    {
        "id": 5,
        "purpose": "Identify which packages have the greatest number of versions compared to other packages."
    },
    {
       "id": 6,
        "purpose": "Identify the valid version for this package"
    }
]

