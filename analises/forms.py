from django import forms
from django.contrib.auth.forms import AuthenticationForm, UserCreationForm
from django.contrib.auth.models import User


class RegistoForm(UserCreationForm):
    """RF13 — criar conta."""

    email = forms.EmailField(label="Email", required=True)

    class Meta:
        model = User
        fields = ["username", "email"]
        labels = {"username": "Nome de utilizador"}

    def clean_email(self):
        email = self.cleaned_data["email"].lower()
        if User.objects.filter(email__iexact=email).exists():
            raise forms.ValidationError("Já existe uma conta com este email.")
        return email


class LoginForm(AuthenticationForm):
    """RF13 — iniciar sessão (aceita nome de utilizador ou email)."""

    username = forms.CharField(label="Nome de utilizador ou email")

    def clean(self):
        valor = self.cleaned_data.get("username", "")
        if "@" in valor:
            u = User.objects.filter(email__iexact=valor).first()
            if u:
                self.cleaned_data["username"] = u.username
        return super().clean()
