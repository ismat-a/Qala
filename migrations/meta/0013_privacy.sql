-- Kişisel veri istekleri: dışa aktarma sınırı (kullanıcı başına günde 1) ve unutma kaydı.
-- Unutulan kullanıcıdan geriye yalnızca kimliği ve zamanı kalır (içerik yok): hangi isteğin ne
-- zaman yerine getirildiğinin kanıtı.
CREATE TABLE privacy_requests (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    user_id    uuid NOT NULL,
    kind       text NOT NULL CHECK (kind IN ('export', 'forget')),
    at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id, kind)
);
