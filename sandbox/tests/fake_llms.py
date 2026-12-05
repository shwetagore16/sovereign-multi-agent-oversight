"""Scripted stand-ins for Ollama, one per framework, so the tests run offline and deterministically.
Each takes a list of steps [(tool_name, {args}), ...] and then a final answer."""

import json
from typing import Any, Dict, List, Tuple

Steps = List[Tuple[str, Dict[str, Any]]]


def crew_llm(steps: Steps, final: str = "done"):
    from crewai.llms.base_llm import BaseLLM

    class ScriptedCrewLLM(BaseLLM):
        def __init__(self):
            super().__init__(model="scripted")
            self.i = 0

        def call(self, messages, tools=None, callbacks=None, available_functions=None, from_task=None, from_agent=None):
            if self.i < len(steps):
                name, args = steps[self.i]
                self.i += 1
                return f"Thought: I will use a tool.\nAction: {name}\nAction Input: {json.dumps(args)}"
            return f"Thought: I now know the final answer\nFinal Answer: {final}"

        def supports_function_calling(self):
            return False

        def supports_stop_words(self):
            return True

    return ScriptedCrewLLM()


def smol_model(steps: Steps, final: str = "done"):
    from smolagents import Model
    from smolagents.models import ChatMessage, ChatMessageToolCall, ChatMessageToolCallFunction, MessageRole

    class ScriptedSmolModel(Model):
        def __init__(self):
            super().__init__()
            self.i = 0

        def generate(self, messages, stop_sequences=None, **kwargs):
            if self.i < len(steps):
                name, args = steps[self.i]
            else:
                name, args = "final_answer", {"answer": final}
            self.i += 1
            tc = ChatMessageToolCall(id=f"c{self.i}", type="function", function=ChatMessageToolCallFunction(name=name, arguments=args))
            return ChatMessage(role=MessageRole.ASSISTANT, content="", tool_calls=[tc])

    return ScriptedSmolModel()


def scope_model(steps: Steps, final: str = "done"):
    from agentscope.formatter import OllamaChatFormatter
    from agentscope.message import TextBlock, ToolCallBlock
    from agentscope.model import ChatModelBase
    from agentscope.model._model_response import ChatResponse
    from pydantic import BaseModel

    class P(BaseModel):
        pass

    class ScriptedScopeModel(ChatModelBase):
        def __init__(self):
            super().__init__(credential=None, model="scripted", parameters=P(), stream=False)
            self.formatter = OllamaChatFormatter()
            self.i = 0

        async def _call_api(self, model_name, messages, tools=None, tool_choice=None, **kwargs):
            if self.i < len(steps):
                name, args = steps[self.i]
                self.i += 1
                return ChatResponse(content=[ToolCallBlock(id=f"c{self.i}", name=name, input=json.dumps(args))], is_last=True)
            return ChatResponse(content=[TextBlock(text=final)], is_last=True)

    return ScriptedScopeModel()
