#pragma once

// The model's own chat template, applied to one prompt.
//
// The template is the model's, not this program's: the model declares it in
// its own metadata and it is the only thing that knows how the model was
// trained to be spoken to.
//
// Three shapes are rendered:
//
//   a prompt field      {{ .Prompt }} and the like
//   a message field     {{ messages[0]['content'] }} and the like
//   a conversation      a Jinja template, which is rendered from the special
//                       tokens the template carries
//
// The third one is the common case for a model that was trained on chat and
// whose template was written for a template engine this program does not
// have. Those templates are rendered by the family the model belongs to, and
// the family is read out of the template's own special tokens: a template
// that carries <|start_header_id|> is a Llama-3 template, and one that
// carries <|im_start|> is a ChatML template. The tokens come from the
// model's metadata, so what is produced is the format the model was trained
// on.
//
// A template that carries none of these and has no field is not rendered.
// The caller is told so, rather than being given a raw prompt that the model
// was not trained to follow.

#include <string>
#include <vector>

namespace deep2 {

// One parameter of one tool.
struct ToolParameter {
    std::string name;
    std::string type;   // "string", "integer", "object", "array"
};

// One tool, as the model is told about it.
struct ToolSpec {
    std::string name;
    std::string description;
    std::vector<ToolParameter> parameters;
};

// Render the template around a prompt.
//
// Returns false and fills `whyNot` when the template cannot be rendered.
inline bool ApplyChatTemplateChecked(const std::string& templateText, const std::string& prompt,
                                     std::string& rendered, std::string& whyNot) {
    rendered.clear();
    whyNot.clear();
    if (templateText.empty()) {
        whyNot = "the model carries no chat template";
        return false;
    }

    // A conversation template.
    //
    // The family is read out of the template's own special tokens, and the
    // prompt is placed the way that family places it.
    //
    // This is checked before the field forms, because a conversation
    // template also mentions a message field, and substituting into it
    // would leave the template's own control tags in the prompt.
    if (templateText.find("<|start_header_id|>") != std::string::npos) {
        rendered =
            "<|begin_of_text|><|start_header_id|>user<|end_header_id|>\n\n" + prompt +
            "<|eot_id|><|start_header_id|>assistant<|end_header_id|>\n\n";
        return true;
    }
    if (templateText.find("<|im_start|>") != std::string::npos) {
        rendered = "<|im_start|>user\n" + prompt + "<|im_end|>\n<|im_start|>assistant\n";
        return true;
    }
    if (templateText.find("<start_of_turn>") != std::string::npos) {
        rendered = "<start_of_turn>user\n" + prompt + "<end_of_turn>\n<start_of_turn>model\n";
        return true;
    }

    // A field of the shape {{ .Prompt }}.
    for (const char* field : {"{{ .Prompt }}", "{{.Prompt}}", "{{ .prompt }}", "{{.prompt}}"}) {
        const size_t at = templateText.find(field);
        if (at == std::string::npos) continue;
        rendered = templateText;
        rendered.replace(at, std::string(field).size(), prompt);
        // The remaining fields are removed rather than left in place: a
        // template that asks for a system message and gets none has to say
        // so, and the simplest honest answer is to drop the line.
        for (const char* other : {"{{ .System }}", "{{.System}}", "{{ .SystemPrompt }}",
                                  "{{.SystemPrompt}}", "{{ .Role }}", "{{.Role}}"}) {
            size_t pos = rendered.find(other);
            while (pos != std::string::npos) {
                rendered.replace(pos, std::string(other).size(), "");
                pos = rendered.find(other);
            }
        }
        return true;
    }

    // A field of the shape {{ messages[0]['content'] }}.
    //
    // The field is looked for without its braces, so a template that writes
    // it as {{- messages[0]['content'] + '<|eot_id|>' -}} is found too.
    for (const char* field : {"messages[0]['content']", "messages[0][\"content\"]",
                              "messages[0].content", "message['content']", "message[\"content\"]",
                              "message.content"}) {
        const size_t at = templateText.find(field);
        if (at == std::string::npos) continue;
        rendered = templateText;
        rendered.replace(at, std::string(field).size(), prompt);
        return true;
    }

    whyNot = "the model's chat template is a conversation template that this build "
             "does not render; run with a raw prompt instead";
    return false;
}

// The template, rendered.
//
// A template that cannot be rendered leaves the prompt as it was. The run
// checks the template before it starts, so this path is only reached for a
// template that was found renderable.
inline std::string ApplyChatTemplate(const std::string& templateText, const std::string& prompt) {
    std::string rendered;
    std::string whyNot;
    if (!ApplyChatTemplateChecked(templateText, prompt, rendered, whyNot)) return prompt;
    return rendered;
}

// ---------------------------------------------------------------------------
// The conversation form
// ---------------------------------------------------------------------------
//
// A tool-calling model is not a model that answers a question. It is a model
// that was trained to be spoken to in a conversation whose turns carry
// roles, and whose tool calls and tool results are turns of that
// conversation.
//
// So the agent loop does not invent a protocol. It renders the model's own
// conversation, with the tools it is allowed to use, and it puts the tool
// results back where the model's training says tool results go.
//
// The turns are the ones the model was trained with:
//
//   system    the instructions and the list of tools
//   user      the request
//   assistant the tool call the model made
//   ipython   the result of that tool call
//
// The "ipython" role is the one the Llama-3 template uses for a tool
// result, and the tool result is carried in a <tool_response> block in the
// ChatML form that Qwen and the other ChatML models use.

namespace chat {

struct Turn {
    std::string role;      // "user", "assistant", "ipython", "tool"
    std::string content;   // what the turn says
    bool isToolCall = false; // the turn is a tool call, not an answer
};

// The tools, in the form the model's template lists them.
//
// The form is the one the model's own template asks for: a name, a
// description, and the parameters with their types.
inline std::string ToolsJson(const std::vector<ToolSpec>& tools) {
    std::string out = "[";
    for (size_t i = 0; i < tools.size(); ++i) {
        if (i) out += ",";
        out += "{\"name\": \"" + tools[i].name + "\", \"description\": \"" + tools[i].description +
               "\", \"parameters\": {\"type\": \"object\", \"properties\": {";
        for (size_t p = 0; p < tools[i].parameters.size(); ++p) {
            if (p) out += ", ";
            out += "\"" + tools[i].parameters[p].name + "\": {\"type\": \"" +
                   tools[i].parameters[p].type + "\"}";
        }
        out += "}, \"required\": [";
        for (size_t p = 0; p < tools[i].parameters.size(); ++p) {
            if (p) out += ", ";
            out += "\"" + tools[i].parameters[p].name + "\"";
        }
        out += "]}}";
    }
    out += "]";
    return out;
}

// The Llama-3 conversation.
//
// The special tokens are the model's own, and they are the ones the
// template in the model's metadata carries.
inline std::string RenderLlama3(const std::string& system, const std::string& tools,
                                 const std::vector<Turn>& turns) {
    std::string out = "<|begin_of_text|><|start_header_id|>system<|end_header_id|>\n\n";
    out += system;
    if (!tools.empty()) {
        out += "\n\nYou have access to the following functions. To call a function, please "
               "respond with JSON for a function call.\n"
               "Respond in the format {\"name\": function name, \"parameters\": dictionary of "
               "argument name and its value}.\n"
               "Do not use variables.\n\n" + tools + "\n";
    }
    out += "<|eot_id|>";
    for (const Turn& turn : turns) {
        const std::string role = turn.role == "ipython" ? "ipython" : turn.role;
        out += "<|start_header_id|>" + role + "<|end_header_id|>\n\n" + turn.content + "<|eot_id|>";
    }
    out += "<|start_header_id|>assistant<|end_header_id|>\n\n";
    return out;
}

// The ChatML conversation.
inline std::string RenderChatML(const std::string& system, const std::string& tools,
                                const std::vector<Turn>& turns) {
    std::string out = "<|im_start|>system\n";
    out += system;
    if (!tools.empty()) {
        out += "\n\nYou are provided with function signatures within <tools></tools> XML tags. "
               "You may call one or more functions to assist with the user query.\n"
               "You should call the function with the proper arguments and return the result.\n"
               "<tools>" + tools + "</tools>";
    }
    out += "<|im_end|>\n";
    for (const Turn& turn : turns) {
        if (turn.role == "ipython" || turn.role == "tool") {
            out += "<|im_start|>user\n<tool_response>\n" + turn.content +
                   "\n</tool_response><|im_end|>\n";
        } else {
            out += "<|im_start|>" + turn.role + "\n" + turn.content + "<|im_end|>\n";
        }
    }
    out += "<|im_start|>assistant\n";
    return out;
}

// The conversation, in the model's own form.
//
// The family is read out of the template's special tokens. A template that
// names neither family is not rendered, and the caller falls back to the
// plain prompt.
inline bool RenderConversation(const std::string& templateText, const std::string& system,
                                const std::string& tools, const std::vector<Turn>& turns,
                                std::string& rendered, std::string& whyNot) {
    rendered.clear();
    whyNot.clear();
    if (templateText.find("<|start_header_id|>") != std::string::npos) {
        rendered = RenderLlama3(system, tools, turns);
        return true;
    }
    if (templateText.find("<|im_start|>") != std::string::npos) {
        rendered = RenderChatML(system, tools, turns);
        return true;
    }
    whyNot = "the model's chat template names no known conversation form";
    return false;
}

} // namespace chat

} // namespace deep2
