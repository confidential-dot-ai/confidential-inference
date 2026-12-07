"""The provider models feed document meets the V2 model document schema.

document.json is the feed the gateway writes for settings.json
(services/gateway/tests/provider_feed.rs checks that), and settings.json is
what the chart renders from values.yaml (tests/helm/test_render.py checks
that). So the chart's defaults, the gateway's writer and the schema are
checked together.
"""

import copy
import json
import unittest
from pathlib import Path

import jsonschema

HERE = Path(__file__).resolve().parent / "provider-feed"


def load(name):
    return json.loads((HERE / name).read_text(encoding="utf-8"))


class ProviderFeedSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = load("model-document-v2.schema.json")
        cls.documents = load("document.json")["data"]

    def assert_invalid(self, document):
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.validate(document, self.schema)

    def test_every_document_meets_the_schema(self):
        self.assertTrue(self.documents)
        for document in self.documents:
            jsonschema.validate(document, self.schema)

    def test_the_schema_refuses_unknown_keys_and_wrong_types(self):
        document = self.documents[0]
        unknown_root = {**document, "owned_by": "us"}
        self.assert_invalid(unknown_root)
        unknown_nested = copy.deepcopy(document)
        unknown_nested["output_modalities"][0]["supported_parameters"]["top_k"]["step"] = 1
        self.assert_invalid(unknown_nested)
        number_price = copy.deepcopy(document)
        number_price["input_modalities"][0]["pricing"][0]["cost_usd"] = 0.00000014
        self.assert_invalid(number_price)
        camel_case = {key: value for key, value in document.items() if key != "schema_version"}
        self.assert_invalid({**camel_case, "schemaVersion": "2.4"})

    def test_integer_bounds_stay_integers(self):
        parameters = self.documents[0]["output_modalities"][0]["supported_parameters"]
        for name, descriptor in parameters.items():
            if descriptor["type"] == "integer":
                for bound in ("min", "max"):
                    if bound in descriptor:
                        self.assertIs(type(descriptor[bound]), int, name)


if __name__ == "__main__":
    unittest.main()
