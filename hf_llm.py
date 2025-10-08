from transformers import AutoTokenizer, AutoModelForCausalLM
import torch

# Load tokenizer and model (one-time load)
tokenizer = AutoTokenizer.from_pretrained("microsoft/phi-2")
model = AutoModelForCausalLM.from_pretrained("microsoft/phi-2")
device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
model.to(device)

def hf_genai(prompt):
    try:
        # Tokenize input
        inputs = tokenizer(prompt, return_tensors="pt", truncation=True).to(device)

        # Generate response
        response_ids = model.generate(
            inputs.input_ids,
            max_new_tokens=256,
            do_sample=True,
            temperature=0.7,
            pad_token_id=tokenizer.eos_token_id,
        )

        # Decode response
        output_text = tokenizer.decode(response_ids[0], skip_special_tokens=True)
        return output_text.strip()

    except Exception as e:
        return f"❌ HF GenAI error: {e}"
