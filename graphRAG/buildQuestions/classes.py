import typing

class Question:
    def __init__(self,id,question,questionType,parameters=None,options=None):
        self.id = id
        self.question = question
        self.questionType = self.formatQuestions(questionType)
        self.parameters = parameters
        self.options = options
        
    def formatQuestions(self,question_type):
        if question_type == "TF":
            return "True/False"
        elif question_type == "OE":
            return "Open Ended"
        elif question_type == "MC":
              return "Multiple Choice"
        elif question_type == "SC":
              return "Single Choice"
        elif question_type == "FB":
            return "Fill in the Blank"
    
    def getParameters(self):
        return self.parameters
    
    def setQuestionType(self,questionType):
        self.questionType = questionType
    
    def setOptions(self,options):
        self.options = options
    
    def __str__(self):
            return (
                f"Question: "
                f"id={self.id}, "
                f"question={self.question}, "
                f"type='{self.questionType}', "
                f"parameter={self.parameters})"
                f"options={self.options})"
            )
            
    def to_dict(self):
        parameters = []
        if self.parameters:
            for key,value in self.parameters.items():
                parameters.append(value.__dict__)
        return {"id":self.id, 
        "question":self.question,
        "type":self.questionType,
        "parameters": parameters,
        "options": self.options 
    }

class ExpectedAnswer:
    def __init__(self, id, questionType, question) -> None:
        self.id: typing.Any = id
        self.answer = None
        self.questionType: typing.Any = questionType
        self.question: typing.Any = question

    def setAnswer(self, answer) -> None:
        self.answer = answer

    def getAnswer(self):
        return self.answer

    def getQuestion(self) -> typing.Any:
        return self.question

    def getType(self) -> typing.Any:
        return self.questionType

    def getID(self) -> typing.Any:
        return self.id
    

    def generate_expected_answers(self, result, expected_answer=None) -> None:
        if self.questionType == "TF":
            self.setAnswer(bool(result))
        elif self.questionType == "OE":
            self.setAnswer(expected_answer.format(answer=result))
        elif self.questionType in ("MC", "SC", "FB"):
            self.setAnswer(result)

    def __str__(self):
        return (
            f"ExpectedAnswer("
            f"id={self.id}, "
            f"questionType={self.questionType}, "
            f"question='{self.question}', "
            f"answer={self.answer})"
        )
    
    def __repr__(self):
            return (
                f"ExpectedAnswer("
                f"id={self.id}, "
                f"questionType={self.questionType}, "
                f"question='{self.question}', "
                f"answer={self.answer})"
    )
            
    def to_dict(self):
        return {"id": self.id,"question":self.question,"type":self.questionType,"answer":self.answer}
        
    


class Parameter:
    def __init__(self, name, isNeeded, value) -> None:
        self.name: typing.Any = name
        self.isNeeded: typing.Any = isNeeded
        self.value: typing.Any = value

    def getName(self):
        return self.name

    def getIsNeeded(self):
        return self.isNeeded

    def getValue(self):
        return self.value

    def __repr__(self):
        return (
           f"Parameter("
            f"name={self.name}, "
            f"isNeeded={self.isNeeded}, "
            f"value={self.value})"
        )
    def __str__(self):
        return (
            f"Parameter("
            f"name={self.name}, "
            f"isNeeded={self.isNeeded}, "
            f"value={self.value})"
        )
    
    def to_dict(self):
        return {"name":self.name,"isNeeded":self.isNeeded,"value":self.value}


class Rationale:
    def __init__(self, questionID, cypherQuery, purpose, parameters=None) -> None:
        self.questionID = questionID
        self.parameters = parameters
        self.cypherQuery = cypherQuery
        self.purpose = purpose

    def getParameters(self):
        return self.parameters

    def getCypherQuery(self):
        return self.cypherQuery

    def getQuestionID(self):
        return self.questionID

    def getPurpose(self):
        return self.purpose
    
    def __repr__(self):
        return (
                    f"Rationale("
                    f"questionID={self.questionID}, "
                    f"purpose='{self.purpose}', "
                    f"cypherQuery='{self.cypherQuery}', "
                    f"parameters={self.parameters})"
        )

    def __str__(self):
        return (
            f"Rationale("
            f"questionID={self.questionID}, "
            f"purpose='{self.purpose}', "
            f"cypherQuery='{self.cypherQuery}', "
            f"parameters={self.parameters})"
        )
    
    def to_dict(self):
        return {"questionId":self.questionID,"purpose":self.purpose,"query":self.cypherQuery,"parameters":self.parameters}