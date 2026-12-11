
import json

from questions import questions,questions_related_queries,question_intents
import re
from classes import *
import random


URI = "bolt://localhost:7687"
from neo4j import GraphDatabase


def make_dictionary(json,value):
    queries = dict()
    for i in json:
        if i["id"] not in queries:
            queries[i["id"]] = i[value]
    return queries


##args is a dictonary of parameters
def tx_reusable_function(tx,query,args):
    result = tx.run(query,args)
    return [record.data() for record in result]


def running_queries(query,parameters=None):
    with GraphDatabase.driver(URI) as driver:
            driver.verify_connectivity()
            with driver.session() as session:
                result = session.execute_read(tx_reusable_function, query,parameters)
                if result is None:
                    return None
                return result


##the parameters_needed value will be important
def generate_parameters(values,parameters_needed):
    all_parameters = list()
    parameterObjects = list()
    if parameters_needed is None:
        return all_parameters,parameterObjects
    
    for package,version in values.items():
        
        data = dict()
        parameterObject = dict()
        
        if "package" in parameters_needed:
            p_parameter = Parameter("Package",True,package)
            data["P"] = package
            parameterObject["P"] = p_parameter
        
        if "version" in parameters_needed:
            for v in version:
                version_params = data.copy()
                version_params["V"] = v
                
                v_parameter = Parameter("Version",True,v)
                
                version_param_obecjt = parameterObject.copy()
                version_param_obecjt["V"] = v_parameter
                
                all_parameters.append(version_params)
                parameterObjects.append(version_param_obecjt)
        else:
            all_parameters.append(data)
            parameterObjects.append(parameterObject)
    return all_parameters, parameterObjects
            


rng = random.Random(42) 


##Function used to create the Options for Multiple Choice and Single Choice
def build_options(d_query, params, correct_items, q_type):
    """Returns (options, gold). Returns (None, None) if there isn't enough data for this question."""
    if not correct_items:
        return None, None

    query_params = dict(params)
    query_params["exclude"] = correct_items
    query_params["offset"] = rng.randint(0, 1000)
    rows = running_queries(d_query, query_params)
    found = rows[0]["answer"] if rows else []

    wrong_items = []
    for item in found:
        if item not in correct_items and item not in wrong_items:
            wrong_items.append(item)

    if q_type == "SC":
        n_correct = 1
    else:
        n_correct = rng.randint(1, min(3, len(correct_items)))

    picked_correct = rng.sample(correct_items, n_correct)
    picked_wrong = rng.sample(wrong_items, 4 - n_correct)

    items = picked_correct + picked_wrong
    rng.shuffle(items)

    options = {}
    gold_letters = []
    for letter, item in zip("ABCD", items):
        options[letter] = item
        if item in picked_correct:
            gold_letters.append(letter)

    if q_type == "SC":
        return options, gold_letters[0]
    return options, gold_letters



def create_questions(values):
    queries_dict = make_dictionary(questions_related_queries,"query")
    intent_dict = make_dictionary(question_intents,"purpose")
    expectedAnswers = list()
    rationales = list()
    questionsObject = list()
    
    for i in questions:
        id = i["id"]
        parameters_needed = i["parameters"]
        q = i["question"]
        expected_answer = i.get("expected_answer_template",None)
        q_type = i.get("question_type",None)
        d_query = i.get("multi_choice_query",None)
        query = queries_dict[id]
        purpose = intent_dict[id]
        
        all_parameters , parameterObjects = generate_parameters(values,parameters_needed)
        
        if parameters_needed is None:
            expectedAnswer = ExpectedAnswer(id,q_type,q)
            expectedAnswers.append(expectedAnswer)
            
            result = running_queries(query)
            r = result[0].get("answer")
            if expected_answer:
                expectedAnswer.generate_expected_answers(r,expected_answer)
            rationale = Rationale(id,query,purpose)
            question = Question(id,q,q_type)
            questionsObject.append(question)
            rationales.append(rationale)
            
            continue
        
        for i in range(len(all_parameters)):
            p = all_parameters[i]
            parameterObject = parameterObjects[i]
            new_question = q.format(
                P=p.get("P",""),
                V=p.get("V","")
            )
        
            expectedAnswer = ExpectedAnswer(id,q_type,new_question)
            expectedAnswers.append(expectedAnswer)
            result = running_queries(query,p)
            r = result[0].get("answer")
            
            options = None
            correct_answer = r
            if q_type in ("SC", "MC"):
                print("heeeere")
                options, correct_answer = build_options(d_query,p,r, q_type)
                print(options)
                print(correct_answer)

            if expected_answer:
                expectedAnswer.generate_expected_answers(correct_answer,expected_answer)
            else:
                expectedAnswer.generate_expected_answers(correct_answer)
            
            question = Question(id,new_question,q_type,parameterObject,options)
            questionsObject.append(question)
            
            rationale = Rationale(id,query,purpose,parameterObject)
            rationales.append(rationale)    
            
                
    return expectedAnswers,rationales,questionsObject
                
    
def save_benchmark_questions(questions):
    benchmark = []
    for i in questions:
        benchmark.append(i.to_dict())
    
    print(benchmark)
    with open("benchmark.json","w") as file:
        json.dump(benchmark,file,indent=4)

def save_expected_answers(expectedAnswers):
    pass

def save_rationale(rationale):
    pass

def main():
    valid_version = dict()
    valid_version["websockets"] = ["3.3"]

    expectedAnswers,rationale,questions = create_questions(valid_version) 
    save_benchmark_questions(questions)
    pass

main()